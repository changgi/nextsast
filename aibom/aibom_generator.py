"""
aibom/aibom_generator.py — NextSAST v7.1 AIBOM 생성기
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
AI BOM (Artificial Intelligence Bill of Materials)
CycloneDX ML-BOM 1.6 표준 준수

기능:
  - 코드베이스에서 AI/ML 라이브러리 자동 탐지
  - Shadow AI 감지 (미승인 AI 도구)
  - AI 모델 메타데이터 수집 (공급자, 버전, 라이선스)
  - OWASP LLM Top 10 매핑
  - 국내 AI 가이드라인 (KISA, 개인정보위) 준수 여부 확인
  - CycloneDX ML-BOM JSON 출력

Agent-6 Shadow AI Controller 연동 모듈
기획서 섹션 6 "Shadow AI 관리" 구현
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional


# ── AI 라이브러리 카탈로그 ────────────────────────────────────────────────────

@dataclass
class AILibraryInfo:
    name:         str
    category:     str      # llm / ml_framework / vector_db / embedding / agent / image_gen
    provider:     str
    risk_level:   str      # HIGH / MEDIUM / LOW
    data_egress:  bool     # 외부 데이터 전송 여부
    license_type: str      # MIT / Apache-2.0 / Commercial / Unknown
    owasp_llm:    str      # 관련 OWASP LLM Top10 항목
    approved:     Optional[bool] = None   # None=미확인


AI_LIBRARY_CATALOG: Dict[str, AILibraryInfo] = {
    # ── LLM 클라이언트 ─────────────────────────────────────────────────────
    "openai": AILibraryInfo(
        "openai", "llm", "OpenAI", "HIGH", True, "Commercial",
        "LLM01:Prompt Injection, LLM06:Sensitive Information Disclosure",
    ),
    "anthropic": AILibraryInfo(
        "anthropic", "llm", "Anthropic", "HIGH", True, "Commercial",
        "LLM01:Prompt Injection, LLM06:Sensitive Information Disclosure",
    ),
    "groq": AILibraryInfo(
        "groq", "llm", "Groq", "HIGH", True, "Commercial",
        "LLM01:Prompt Injection",
    ),
    "mistralai": AILibraryInfo(
        "mistralai", "llm", "Mistral AI", "HIGH", True, "Commercial",
        "LLM01:Prompt Injection",
    ),
    "cohere": AILibraryInfo(
        "cohere", "llm", "Cohere", "HIGH", True, "Commercial",
        "LLM06:Sensitive Information Disclosure",
    ),
    "google-generativeai": AILibraryInfo(
        "google-generativeai", "llm", "Google", "HIGH", True, "Commercial",
        "LLM01:Prompt Injection, LLM06:Sensitive Information Disclosure",
    ),
    "boto3": AILibraryInfo(
        "boto3", "llm", "Amazon Web Services", "MEDIUM", True, "Apache-2.0",
        "LLM06:Sensitive Information Disclosure",
    ),
    "azure-ai-inference": AILibraryInfo(
        "azure-ai-inference", "llm", "Microsoft", "HIGH", True, "MIT",
        "LLM01:Prompt Injection",
    ),

    # ── ML 프레임워크 ──────────────────────────────────────────────────────
    "torch": AILibraryInfo(
        "torch", "ml_framework", "Meta", "LOW", False, "BSD-3-Clause",
        "LLM04:Model Denial of Service",
    ),
    "tensorflow": AILibraryInfo(
        "tensorflow", "ml_framework", "Google", "LOW", False, "Apache-2.0",
        "LLM04:Model Denial of Service",
    ),
    "transformers": AILibraryInfo(
        "transformers", "ml_framework", "Hugging Face", "MEDIUM", False, "Apache-2.0",
        "LLM02:Insecure Output Handling, LLM04:Model Denial of Service",
    ),
    "diffusers": AILibraryInfo(
        "diffusers", "image_gen", "Hugging Face", "MEDIUM", False, "Apache-2.0",
        "LLM09:Overreliance",
    ),
    "scikit-learn": AILibraryInfo(
        "scikit-learn", "ml_framework", "Community", "LOW", False, "BSD-3-Clause",
        "",
    ),
    "xgboost": AILibraryInfo(
        "xgboost", "ml_framework", "Community", "LOW", False, "Apache-2.0", "",
    ),
    "lightgbm": AILibraryInfo(
        "lightgbm", "ml_framework", "Microsoft", "LOW", False, "MIT", "",
    ),

    # ── LLM 오케스트레이션 ─────────────────────────────────────────────────
    "langchain": AILibraryInfo(
        "langchain", "agent", "LangChain", "HIGH", True, "MIT",
        "LLM01:Prompt Injection, LLM08:Excessive Agency",
    ),
    "langchain-core": AILibraryInfo(
        "langchain-core", "agent", "LangChain", "HIGH", True, "MIT",
        "LLM01:Prompt Injection, LLM08:Excessive Agency",
    ),
    "llama-index": AILibraryInfo(
        "llama-index", "agent", "LlamaIndex", "HIGH", True, "MIT",
        "LLM01:Prompt Injection, LLM08:Excessive Agency",
    ),
    "autogen": AILibraryInfo(
        "autogen", "agent", "Microsoft", "HIGH", True, "Creative Commons",
        "LLM08:Excessive Agency",
    ),
    "crewai": AILibraryInfo(
        "crewai", "agent", "CrewAI", "HIGH", True, "MIT",
        "LLM08:Excessive Agency",
    ),
    "semantic-kernel": AILibraryInfo(
        "semantic-kernel", "agent", "Microsoft", "HIGH", True, "MIT",
        "LLM01:Prompt Injection, LLM08:Excessive Agency",
    ),
    "haystack": AILibraryInfo(
        "haystack-ai", "agent", "deepset", "HIGH", True, "Apache-2.0",
        "LLM01:Prompt Injection",
    ),
    "dspy": AILibraryInfo(
        "dspy-ai", "agent", "Stanford NLP", "MEDIUM", True, "MIT",
        "LLM01:Prompt Injection",
    ),

    # ── 벡터 DB / 임베딩 ───────────────────────────────────────────────────
    "chromadb": AILibraryInfo(
        "chromadb", "vector_db", "Chroma", "MEDIUM", False, "Apache-2.0",
        "LLM06:Sensitive Information Disclosure",
    ),
    "pinecone-client": AILibraryInfo(
        "pinecone-client", "vector_db", "Pinecone", "HIGH", True, "Commercial",
        "LLM06:Sensitive Information Disclosure",
    ),
    "weaviate-client": AILibraryInfo(
        "weaviate-client", "vector_db", "Weaviate", "MEDIUM", True, "BSD-3-Clause",
        "LLM06:Sensitive Information Disclosure",
    ),
    "qdrant-client": AILibraryInfo(
        "qdrant-client", "vector_db", "Qdrant", "MEDIUM", False, "Apache-2.0",
        "LLM06:Sensitive Information Disclosure",
    ),
    "sentence-transformers": AILibraryInfo(
        "sentence-transformers", "embedding", "Hugging Face", "LOW", False, "Apache-2.0", "",
    ),
    "faiss-cpu": AILibraryInfo(
        "faiss-cpu", "vector_db", "Meta", "LOW", False, "MIT", "",
    ),

    # ── 코드 생성 / 자동화 ────────────────────────────────────────────────
    "github-copilot": AILibraryInfo(
        "github-copilot", "llm", "GitHub/Microsoft", "HIGH", True, "Commercial",
        "LLM09:Overreliance, LLM10:Model Theft",
    ),
    "codeium": AILibraryInfo(
        "codeium", "llm", "Codeium", "HIGH", True, "Commercial",
        "LLM09:Overreliance",
    ),
}


# ── 탐지 패턴 ─────────────────────────────────────────────────────────────────

# requirements.txt / pyproject.toml 등에서 패키지명 추출 패턴
REQ_PATTERN  = re.compile(r"^([\w\-\.]+)\s*(?:[><=!~^]+.*)?$", re.MULTILINE)

# import/from 구문에서 모듈명 추출
IMPORT_PATTERN = re.compile(
    r"(?:^|\n)\s*(?:import|from)\s+([\w\.]+)",
    re.MULTILINE,
)

# AI API 키 / 엔드포인트 패턴 (Shadow AI 탐지)
SHADOW_AI_PATTERNS = [
    (re.compile(r"(?i)OPENAI_API_KEY\s*=\s*['\"][A-Za-z0-9_\-]{20,}['\"]"), "OpenAI API Key"),
    (re.compile(r"(?i)ANTHROPIC_API_KEY\s*=\s*['\"][A-Za-z0-9_\-]{20,}['\"]"), "Anthropic API Key"),
    (re.compile(r"(?i)GROQ_API_KEY\s*=\s*['\"][A-Za-z0-9_\-]{20,}['\"]"), "Groq API Key"),
    (re.compile(r"(?i)(?:openai|anthropic|groq)\.(?:Client|AsyncClient|OpenAI)\s*\("), "AI 클라이언트 초기화"),
    (re.compile(r"(?i)ChatCompletion\.create|client\.chat\.completions\.create"), "LLM API 직접 호출"),
    (re.compile(r"(?i)pipeline\s*\(\s*['\"](?:text-generation|summarization|question-answering)['\"]"),
     "Hugging Face Pipeline"),
    (re.compile(r"(?i)from\s+langchain"), "LangChain 사용"),
    (re.compile(r"(?i)import\s+autogen"), "AutoGen 사용"),
    (re.compile(r"(?i)from\s+crewai"), "CrewAI 사용"),
]


# ── 데이터 클래스 ─────────────────────────────────────────────────────────────

@dataclass
class AIComponent:
    """탐지된 AI 컴포넌트"""
    name:          str
    version:       str
    category:      str
    provider:      str
    risk_level:    str
    data_egress:   bool
    license_type:  str
    owasp_llm:     str
    source_file:   str
    approved:      Optional[bool]
    purl:          str = ""

    def __post_init__(self):
        if not self.purl:
            self.purl = f"pkg:pypi/{self.name}@{self.version}"


@dataclass
class ShadowAIFinding:
    """Shadow AI 탐지 결과"""
    pattern_name: str
    filepath:     str
    line_no:      int
    line_content: str
    severity:     str = "HIGH"


@dataclass
class AIBOMReport:
    """AIBOM 분석 리포트"""
    project:          str
    scan_id:          str
    timestamp:        str
    components:       List[AIComponent]
    shadow_findings:  List[ShadowAIFinding]
    risk_summary:     Dict
    compliance:       Dict


# ── AIBOM 생성기 ──────────────────────────────────────────────────────────────

class AIBOMGenerator:
    """
    AI BOM 생성기

    코드베이스를 분석하여 AI/ML 컴포넌트 목록,
    Shadow AI 탐지 결과, CycloneDX ML-BOM을 생성합니다.

    사용 예:
        gen    = AIBOMGenerator(approved_list=["openai","torch"])
        report = gen.analyze("/path/to/project")
        bom    = gen.to_cyclonedx(report)
    """

    def __init__(
        self,
        approved_list: Optional[List[str]] = None,
        catalog:       Optional[Dict[str, AILibraryInfo]] = None,
    ):
        self._approved  = set(approved_list or [])
        self._catalog   = catalog or AI_LIBRARY_CATALOG

    # ── 분석 ────────────────────────────────────────────────────────────────

    def analyze(self, path: str, project: str = "") -> AIBOMReport:
        """프로젝트 경로 전체 분석"""
        p       = Path(path)
        scan_id = str(uuid.uuid4())[:8].upper()
        ts      = datetime.now(timezone.utc).isoformat()

        components:      List[AIComponent]   = []
        shadow_findings: List[ShadowAIFinding] = []
        seen_components: Dict[str, bool]     = {}

        # 파일 순회
        files = list(p.rglob("*")) if p.is_dir() else [p]
        for fp in files:
            if not fp.is_file():
                continue
            name  = fp.name.lower()
            ext   = fp.suffix.lower()

            try:
                content = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            # requirements.txt 류
            if name in ("requirements.txt", "requirements-dev.txt",
                        "requirements-prod.txt", "setup.cfg") or ext == ".toml":
                comps = self._parse_requirements(content, str(fp))
                for c in comps:
                    key = c.name.lower()
                    if key not in seen_components:
                        seen_components[key] = True
                        components.append(c)

            # 소스 파일: import 분석 + Shadow AI
            if ext in (".py", ".js", ".ts", ".go"):
                # import 기반 탐지
                comps = self._detect_from_imports(content, str(fp))
                for c in comps:
                    key = c.name.lower()
                    if key not in seen_components:
                        seen_components[key] = True
                        components.append(c)

                # Shadow AI 탐지
                shadow_findings.extend(self._detect_shadow_ai(content, str(fp)))

        risk_summary = self._risk_summary(components, shadow_findings)
        compliance   = self._compliance_check(components)

        return AIBOMReport(
            project         = project or p.name,
            scan_id         = scan_id,
            timestamp       = ts,
            components      = components,
            shadow_findings = shadow_findings,
            risk_summary    = risk_summary,
            compliance      = compliance,
        )

    # ── 파서 ─────────────────────────────────────────────────────────────────

    def _parse_requirements(self, content: str, source: str) -> List[AIComponent]:
        """requirements.txt 파싱"""
        comps = []
        for m in REQ_PATTERN.finditer(content):
            pkg_name = m.group(1).lower().strip()
            if pkg_name.startswith("#"):
                continue
            info = self._lookup(pkg_name)
            if info:
                comps.append(self._make_component(info, "unknown", source))
        return comps

    def _detect_from_imports(self, content: str, source: str) -> List[AIComponent]:
        """import 구문 분석"""
        comps = []
        for m in IMPORT_PATTERN.finditer(content):
            mod = m.group(1).split(".")[0].lower().replace("_", "-")
            info = self._lookup(mod)
            if info:
                comps.append(self._make_component(info, "unknown", source))
        return comps

    def _detect_shadow_ai(self, content: str, filepath: str) -> List[ShadowAIFinding]:
        """Shadow AI 코드 패턴 탐지"""
        findings = []
        lines    = content.splitlines()
        for rx, pat_name in SHADOW_AI_PATTERNS:
            for i, line in enumerate(lines, 1):
                if rx.search(line):
                    findings.append(ShadowAIFinding(
                        pattern_name = pat_name,
                        filepath     = filepath,
                        line_no      = i,
                        line_content = line.strip()[:120],
                    ))
                    break  # 패턴당 파일 1회
        return findings

    # ── 보조 ─────────────────────────────────────────────────────────────────

    def _lookup(self, pkg_name: str) -> Optional[AILibraryInfo]:
        """카탈로그에서 패키지 정보 조회"""
        # 정확 매칭
        if pkg_name in self._catalog:
            return self._catalog[pkg_name]
        # 부분 매칭 (underscores ↔ hyphens)
        alt = pkg_name.replace("-", "_")
        for key, info in self._catalog.items():
            if key.replace("-", "_") == alt:
                return info
        return None

    def _make_component(
        self, info: AILibraryInfo, version: str, source: str
    ) -> AIComponent:
        approved = None
        if self._approved:
            approved = info.name.lower() in {a.lower() for a in self._approved}

        return AIComponent(
            name         = info.name,
            version      = version,
            category     = info.category,
            provider     = info.provider,
            risk_level   = info.risk_level,
            data_egress  = info.data_egress,
            license_type = info.license_type,
            owasp_llm    = info.owasp_llm,
            source_file  = source,
            approved     = approved,
        )

    def _risk_summary(
        self,
        components:  List[AIComponent],
        shadow:      List[ShadowAIFinding],
    ) -> Dict:
        by_risk = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        by_cat:  Dict[str, int] = {}
        egress   = [c for c in components if c.data_egress]
        unapproved = [c for c in components if c.approved is False]

        for c in components:
            by_risk[c.risk_level] = by_risk.get(c.risk_level, 0) + 1
            by_cat[c.category]    = by_cat.get(c.category, 0) + 1

        # 전체 위험 등급
        level = ("CRITICAL" if unapproved or len(egress) >= 3 else
                 "HIGH"     if by_risk["HIGH"] >= 3 or shadow else
                 "MEDIUM"   if by_risk["HIGH"] >= 1 else "LOW")

        return {
            "total_components": len(components),
            "by_risk_level":    by_risk,
            "by_category":      by_cat,
            "data_egress_count":len(egress),
            "egress_libraries": [c.name for c in egress],
            "shadow_ai_count":  len(shadow),
            "unapproved_count": len(unapproved),
            "unapproved":       [c.name for c in unapproved],
            "overall_risk":     level,
        }

    def _compliance_check(self, components: List[AIComponent]) -> Dict:
        """국내 AI 가이드라인 준수 여부"""
        egress_high = [c for c in components if c.data_egress and c.risk_level == "HIGH"]
        agents      = [c for c in components if c.category == "agent"]

        issues = []
        if egress_high:
            issues.append({
                "guideline": "개인정보보호위 AI 서비스 개인정보 보호 가이드라인 (2024)",
                "issue":     f"개인정보 해외 이전 위험 라이브러리: {[c.name for c in egress_high]}",
                "severity":  "HIGH",
            })
        if agents:
            issues.append({
                "guideline": "KISA AI 보안 가이드라인 2.4 (자율형 AI 에이전트)",
                "issue":     f"자율형 에이전트 사용: {[c.name for c in agents]} — 과잉 권한 검토 필요",
                "severity":  "MEDIUM",
            })
        if any(c.license_type == "Commercial" for c in components):
            issues.append({
                "guideline": "소프트웨어 라이선스 컴플라이언스",
                "issue":     "상용 AI 라이선스 사용 — 계약 검토 필요",
                "severity":  "MEDIUM",
            })

        return {
            "compliant":      len(issues) == 0,
            "issues":         issues,
            "issue_count":    len(issues),
            "guidelines_checked": [
                "개인정보보호위 AI 서비스 개인정보 보호 가이드라인",
                "KISA AI 보안 가이드라인",
                "OWASP LLM Top 10 (2025)",
                "소프트웨어 라이선스 컴플라이언스",
            ],
        }

    # ── CycloneDX ML-BOM 출력 ────────────────────────────────────────────────

    def to_cyclonedx(self, report: AIBOMReport) -> Dict:
        """CycloneDX ML-BOM 1.6 JSON 생성"""
        now = report.timestamp

        return {
            "bomFormat":   "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version":     1,
            "metadata": {
                "timestamp": now,
                "component": {
                    "type":    "machine-learning-model",
                    "name":    report.project,
                    "version": "1.0.0",
                    "bom-ref": f"pkg:app/{report.project}@1.0.0",
                },
                "tools": [{
                    "vendor": "NextSAST",
                    "name":   "NextSAST AIBOM Generator",
                    "version":"7.1.0",
                }],
                "properties": [
                    {"name": "aibom:scan_id",       "value": report.scan_id},
                    {"name": "aibom:shadow_ai_count","value": str(report.risk_summary["shadow_ai_count"])},
                    {"name": "aibom:overall_risk",   "value": report.risk_summary["overall_risk"]},
                    {"name": "aibom:compliant",      "value": str(report.compliance["compliant"])},
                ],
            },
            "components": [
                self._cyclonedx_component(c) for c in report.components
            ],
            "vulnerabilities": self._shadow_ai_vulnerabilities(report.shadow_findings),
            "annotations": [
                {
                    "subjects": [{"ref": f"pkg:pypi/{c.name}"}],
                    "annotator": {"component": {"name": "NextSAST", "version": "7.1.0"}},
                    "timestamp": now,
                    "text": (
                        f"[Shadow AI] {c.name} 미승인 사용 탐지"
                        if c.approved is False else
                        f"[승인됨] {c.name}"
                    ),
                }
                for c in report.components if c.approved is not None
            ],
        }

    def _cyclonedx_component(self, c: AIComponent) -> Dict:
        comp: Dict = {
            "type":    "machine-learning-model" if c.category == "llm" else "library",
            "bom-ref": c.purl,
            "name":    c.name,
            "version": c.version,
            "purl":    c.purl,
            "supplier": {"name": c.provider},
            "licenses": [{"license": {"id": c.license_type}}],
            "properties": [
                {"name": "aibom:category",      "value": c.category},
                {"name": "aibom:risk_level",    "value": c.risk_level},
                {"name": "aibom:data_egress",   "value": str(c.data_egress)},
                {"name": "aibom:approved",      "value": str(c.approved)},
                {"name": "aibom:source_file",   "value": c.source_file},
            ],
        }
        if c.owasp_llm:
            comp["externalReferences"] = [{
                "type": "advisory",
                "url":  "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
                "comment": c.owasp_llm,
            }]
        return comp

    def _shadow_ai_vulnerabilities(self, shadow: List[ShadowAIFinding]) -> List[Dict]:
        return [
            {
                "bom-ref":    f"shadow-ai-{i+1}",
                "id":         f"SHADOW-AI-{i+1:04d}",
                "source":     {"name": "NextSAST Shadow AI Scanner"},
                "ratings":    [{"score": 7.0, "severity": "high", "method": "CVSSv3"}],
                "description": f"미승인 AI 사용 탐지: {f.pattern_name} ({f.filepath}:{f.line_no})",
                "recommendation": "보안팀 승인 후 AIBOM에 등록하고 데이터 흐름을 검토하십시오.",
            }
            for i, f in enumerate(shadow)
        ]

    def to_dict(self, report: AIBOMReport) -> Dict:
        """요약 딕셔너리 (API 응답용)"""
        return {
            "scan_id":        report.scan_id,
            "project":        report.project,
            "timestamp":      report.timestamp,
            "components":     [
                {
                    "name":         c.name,
                    "category":     c.category,
                    "provider":     c.provider,
                    "risk_level":   c.risk_level,
                    "data_egress":  c.data_egress,
                    "license":      c.license_type,
                    "approved":     c.approved,
                    "owasp_llm":    c.owasp_llm,
                }
                for c in report.components
            ],
            "shadow_ai":      [
                {
                    "pattern": f.pattern_name,
                    "file":    f.filepath,
                    "line":    f.line_no,
                }
                for f in report.shadow_findings
            ],
            "risk_summary":   report.risk_summary,
            "compliance":     report.compliance,
        }

    def stats(self) -> dict:
        """AIBOM 통계"""
        bom = self.to_dict()
        comps = bom.get("components", [])
        ai_comps = [c for c in comps if c.get("type") in ("machine-learning-model","ai")]
        return {
            "total_components": len(comps),
            "ai_models":        len(ai_comps),
            "has_cyclonedx":    True,
            "spec_version":     "1.6",
        }

    def check_ai_vulnerabilities(self, cve_db_path: str = None) -> list:
        """AI 모델 컴포넌트의 알려진 취약점 확인"""
        bom    = self.to_dict()
        comps  = bom.get("components", [])
        issues = []
        # 알려진 AI 프레임워크 취약점
        known_vulns = {
            "tensorflow": ["CVE-2022-29216","CVE-2023-25801"],
            "pytorch":    ["CVE-2022-45907"],
            "transformers":["CVE-2023-6730"],
            "langchain":  ["CVE-2023-36188","CVE-2023-39631"],
            "openai":     [],
        }
        for comp in comps:
            name = comp.get("name","").lower()
            for pkg, cves in known_vulns.items():
                if pkg in name and cves:
                    issues.append({
                        "component": comp.get("name",""),
                        "version":   comp.get("version",""),
                        "cves":      cves,
                        "severity":  "HIGH",
                    })
        return issues
