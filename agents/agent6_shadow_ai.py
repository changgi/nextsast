"""
agent6_shadow_ai.py — Shadow AI Controller + AIBOM 생성기
기획서 Agent-6 구현:
  - Shadow AI 자동 탐지 (비승인 AI 도구·모델)
  - AI Inventory 구축
  - AIBOM (AI Bill of Materials) 생성 — CycloneDX ML-BOM 확장
  - MCP 서버 보안 감사
  - AI 사용 정책 집행
"""
from __future__ import annotations
import re
import time
import hashlib
from typing import Dict, List
from datetime import datetime

from agents.orchestrator import AgentResult


# ──────────────────────────────────────────────
# 알려진 AI 도구 목록 (승인/비승인 분류)
# ──────────────────────────────────────────────
APPROVED_AI_TOOLS = {
    "claude", "claude-code", "anthropic",
    "nextsast",
}

SHADOW_AI_PATTERNS = [
    # 비승인 AI SDK/라이브러리
    (r"from\s+openai\s+import|import\s+openai", "OpenAI SDK", "MEDIUM"),
    (r"from\s+anthropic\s+import|import\s+anthropic", "Anthropic SDK", "INFO"),
    (r"from\s+google\.generativeai|import\s+google\.generativeai", "Gemini SDK", "MEDIUM"),
    (r"from\s+groq\s+import|import\s+groq", "Groq SDK", "MEDIUM"),
    (r"from\s+mistralai|import\s+mistralai", "Mistral AI SDK", "MEDIUM"),
    (r"from\s+cohere\s+import|import\s+cohere", "Cohere SDK", "MEDIUM"),
    (r"from\s+replicate\s+import|import\s+replicate", "Replicate SDK", "HIGH"),
    (r"huggingface_hub|from\s+transformers\s+import", "HuggingFace", "LOW"),
    (r"langchain|from\s+langchain", "LangChain", "MEDIUM"),
    (r"llamaindex|llama.index|llama_index", "LlamaIndex", "MEDIUM"),
    (r"autogpt|auto.gpt", "AutoGPT", "HIGH"),
    (r"crewai|from\s+crewai", "CrewAI", "HIGH"),
    # 비승인 AI API 엔드포인트
    (r"api\.openai\.com", "OpenAI API Endpoint", "HIGH"),
    (r"api\.groq\.com", "Groq API Endpoint", "HIGH"),
    (r"generativelanguage\.googleapis\.com", "Google AI API", "MEDIUM"),
    (r"api\.mistral\.ai", "Mistral API Endpoint", "HIGH"),
    (r"api\.together\.ai|api\.togetherai", "Together AI", "HIGH"),
    # 비승인 AI 모델 직접 호출
    (r"model\s*=\s*[\"']gpt-4[\"']|model\s*=\s*[\"']gpt-3", "GPT 모델 직접 지정", "HIGH"),
    (r"model\s*=\s*[\"']gemini-[\"']", "Gemini 모델 직접 지정", "MEDIUM"),
    (r"model\s*=\s*[\"']llama[\"']|model\s*=\s*[\"']mistral", "오픈소스 LLM 직접 지정", "MEDIUM"),
    # 비승인 MCP 서버 패턴
    (r"mcp\.server\s*=|MCP_SERVER_URL\s*=|\"mcp_servers\"", "MCP 서버 설정 감지", "HIGH"),
    (r"stdio_server|StdioServerParameters", "MCP Stdio 서버", "MEDIUM"),
    # Vibe Coding 플랫폼 API
    (r"replit\.com/api|repl\.it/api", "Replit API", "MEDIUM"),
    (r"lovable\.dev/api|lovableapp", "Lovable API", "MEDIUM"),
    (r"bolt\.new/api|stackblitz.*bolt", "Bolt.new API", "MEDIUM"),
    # 비승인 AI Skill 패키지
    (r"cursor[-_]skill|cursor[-_]extension.*ai", "Cursor AI Skill 패키지", "HIGH"),
    (r"claude[-_]skill|claude[-_]tool.*unofficial", "비공식 Claude Tool", "HIGH"),
]

MCP_SECURITY_PATTERNS = [
    (r"allowedTools\s*:\s*\[\s*\".*\*.*\"\s*\]", "MCP 도구 와일드카드 허용", "HIGH"),  # nextsast:ignore — 탐지 규칙 정의(패턴 표)
    (r"filesystem.*write|write.*filesystem", "MCP 파일시스템 쓰기 권한", "HIGH"),
    (r"execute.*command|command.*execute.*mcp", "MCP 명령 실행 권한", "CRITICAL"),  # nextsast:ignore — 탐지 규칙 정의(패턴 표)
    (r"mcp.*no.?auth|auth.*false.*mcp", "MCP 인증 비활성화", "CRITICAL"),
    (r"MCP_SECRET\s*=\s*[\"'][^\"']{1,20}[\"']", "MCP 시크릿 하드코딩", "CRITICAL"),
]

AI_HALLUCINATION_PACKAGES = [
    "langchain-community-extra", "openai-unofficial", "anthropic-unofficial",
    "claude-api-unofficial", "gpt4-api", "chatgpt-api-unofficial",
    "gemini-pro-api", "bard-api", "palm-api-unofficial",
    "langchain-helpers-extra", "openai-stream-unofficial",
]


class ShadowAIController:
    """
    Agent-6: Shadow AI Controller
    비승인 AI 도구·모델·API 엔드포인트 전수 탐지
    AIBOM(AI Bill of Materials) 자동 생성
    """

    AGENT_ID = "6"
    AGENT_NAME = "Shadow AI Controller"

    def analyze(self, content_map: Dict[str, str], scan_path: str) -> AgentResult:
        t0 = time.time()
        findings = []
        ai_inventory = []
        shadow_count = 0

        for filepath, content in content_map.items():
            lines = content.splitlines()

            # Shadow AI 패턴 탐지
            for pattern, tool_name, severity in SHADOW_AI_PATTERNS:
                for i, line in enumerate(lines, 1):
                    if re.search(pattern, line, re.IGNORECASE):
                        is_approved = any(a in tool_name.lower() for a in APPROVED_AI_TOOLS)
                        if not is_approved:
                            shadow_count += 1
                            findings.append(self._make_finding(
                                filepath, i, line, tool_name, severity,
                                f"SHADOW-AI-{tool_name.upper().replace(' ','-')[:20]}"
                            ))
                        # 승인 여부 관계없이 Inventory 기록
                        ai_inventory.append({
                            "tool": tool_name,
                            "filepath": filepath,
                            "line": i,
                            "approved": is_approved,
                            "severity": severity,
                        })

            # MCP 보안 감사
            for pattern, desc, severity in MCP_SECURITY_PATTERNS:
                for i, line in enumerate(lines, 1):
                    if re.search(pattern, line, re.IGNORECASE):
                        findings.append(self._make_finding(
                            filepath, i, line, desc, severity,
                            f"MCP-SEC-{i}", rule_prefix="MCP"
                        ))

            # AI 환각 패키지 탐지
            for pkg in AI_HALLUCINATION_PACKAGES:
                if pkg.lower() in content.lower():
                    findings.append({
                        "rule_id": "AI-HALLUCINATION-PKG",
                        "rule_name": f"AI 환각 패키지 탐지: {pkg}",
                        "severity": "CRITICAL",
                        "confidence": "HIGH",
                        "engine_tier": "L3-Agent6",
                        "filepath": filepath,
                        "line": 1,
                        "line_content": f"package: {pkg}",
                        "kisa_code": "KISA-6-01",
                        "kisa_category": "공급망 보안",
                        "owasp_2025": "A06:2025 - Vulnerable Components",
                        "cwe_ids": ["CWE-1357"],
                        "isms_p_control": "2.9.4",
                        "message": f"AI 환각(Hallucination) 패키지 '{pkg}'가 감지되었습니다. 존재하지 않는 라이브러리로 악성 패키지 감염 위험이 있습니다.",
                        "fix_guide": "해당 패키지의 공식 PyPI/npm 등록 여부를 반드시 확인하십시오. 공식 문서에서 패키지명을 재확인하십시오.",
                        "references": ["https://owasp.org/Top10/2025/"],
                        "cvss_base": 9.8,
                        "status": "OPEN",
                        "language": "all",
                        "taint_path": [],
                        "finding_id": f"FID-HALLUC-{hashlib.sha256(pkg.encode()).hexdigest()[:10].upper()}",
                        "agent": "Agent-6",
                    })

        # AIBOM 생성
        aibom = self._generate_aibom(ai_inventory, scan_path)
        exit_hint = 5 if shadow_count > 0 else 0

        return AgentResult(
            agent_id=self.AGENT_ID,
            agent_name=self.AGENT_NAME,
            findings=findings,
            metadata={
                "shadow_ai_count": shadow_count,
                "ai_inventory_count": len(ai_inventory),
                "aibom": aibom,
                "mcp_issues": sum(1 for f in findings if "MCP" in f.get("rule_id", "")),
                "hallucination_packages": sum(1 for f in findings if "HALLUCINATION" in f.get("rule_id", "")),
            },
            elapsed=time.time() - t0,
            status="WARN" if shadow_count > 0 else "OK",
            exit_hint=exit_hint,
        )

    def _make_finding(self, filepath, line_no, line_content, tool_name, severity, rule_suffix, rule_prefix="SHADOW"):
        return {
            "rule_id": f"{rule_prefix}-AI-{rule_suffix[:20]}",
            "rule_name": f"비승인 AI 도구 탐지: {tool_name}",
            "severity": severity,
            "confidence": "HIGH",
            "engine_tier": "L3-Agent6",
            "filepath": filepath,
            "line": line_no,
            "line_content": line_content.strip()[:100],
            "kisa_code": "KISA-6-01",
            "kisa_category": "보안 기능",
            "owasp_2025": "A05:2025 - Security Misconfiguration",
            "cwe_ids": ["CWE-1357", "CWE-653"],
            "isms_p_control": "2.9.4",
            "message": f"보안팀 미승인 AI 도구 '{tool_name}'의 사용이 탐지되었습니다. 공식 AI 정책에 따라 사전 승인을 받으십시오.",
            "fix_guide": "AI 도구 사용 전 보안팀 승인 프로세스를 거치십시오. 승인된 AI 도구 목록을 확인하십시오.",
            "references": ["https://owasp.org/Top10/2025/"],
            "cvss_base": 6.5 if severity == "HIGH" else 4.3,
            "status": "OPEN",
            "language": "all",
            "taint_path": [],
            "finding_id": f"FID-SHADOW-{hashlib.sha256(f'{filepath}:{line_no}:{tool_name}'.encode()).hexdigest()[:10].upper()}",
            "agent": "Agent-6",
        }

    def _generate_aibom(self, inventory: List[Dict], scan_path: str) -> Dict:
        """
        AIBOM (AI Bill of Materials) 생성
        CycloneDX ML-BOM 1.6 확장 형식
        """
        components = []
        seen = set()
        for item in inventory:
            tool = item["tool"]
            if tool in seen:
                continue
            seen.add(tool)
            components.append({
                "type": "library",
                "name": tool,
                "category": "ai-tool",
                "approved": item["approved"],
                "severity": item["severity"],
                "occurrences": sum(1 for i in inventory if i["tool"] == tool),
            })

        return {
            "bomFormat": "CycloneDX-AIBOM",
            "specVersion": "1.6-ML-BOM",
            "version": 1,
            "serialNumber": f"urn:uuid:{hashlib.sha256(scan_path.encode()).hexdigest()[:32]}",
            "metadata": {
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "tools": [{"name": "NextSAST", "version": "7.1.0"}],
                "component": {"type": "application", "name": scan_path},
            },
            "components": components,
            "summary": {
                "total_ai_tools": len(seen),
                "approved": sum(1 for c in components if c["approved"]),
                "shadow_ai": sum(1 for c in components if not c["approved"]),
            },
        }
