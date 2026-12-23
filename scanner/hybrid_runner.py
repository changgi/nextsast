"""
hybrid_runner.py ─ L1/L2 하이브리드 분석 엔진 오케스트레이터

기획서 섹션 4.1 참조:
  L1 티어: Semgrep Core 방식의 초고속 AST 구문 분석
    - 빌드 환경 불필요, 불완전 코드도 분석
    - 수 초 내 완료, CI PR 즉각 피드백용
    - 단일 파일 스코프 내 패턴 탐지

  L2 티어: CodeQL 방식의 심층 데이터플로우/테인트 추적
    - 크로스 파일(Cross-file) 데이터흐름 추적
    - 다단계 SSRF/역직렬화/SQL Injection 탐지
    - 야간 빌드/정기 ISMS-P 전수 스캔용
"""

import re
import ast
import time
import hashlib
from pathlib import Path
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass, field
from collections import defaultdict

from rules import rule_set as rule_registry
from rules import match_filters
from rules import suppression


def active_rules() -> List[Dict]:
    """지금 활성 룰셋 — `rules.rule_set.RULE_SET` 을 **호출 시점에** 읽는다.

    예전에는 `from rules.rule_set import RULE_SET` 으로 모듈 import 시점의 리스트
    객체를 붙잡아 두었다. 그래서 호출자가 `rules.rule_set.RULE_SET = get_all_rules()`
    로 룰셋을 171개로 바꿔도 L1 엔진은 기본 66개로만 돌았다(2026-12-17 전수 스캔에서
    확인 — `RULES_V5`·`RULES_V5_EXT` 105개가 통째로 빠져 있었다).

    `set_active_rules()`·`rules.rule_set.RULE_SET` 대입 모두 이제 실제로 반영된다.
    """
    return rule_registry.RULE_SET


def set_active_rules(rules: List[Dict]) -> None:
    """활성 룰셋을 바꾼다(모듈 속성 대입과 같은 효과를 이름으로 제공)."""
    rule_registry.RULE_SET = list(rules)


# 테스트·시험 코드 경로. 프로덕션 결함을 보는 룰(예: assert 남용)은 여기를 건너뛴다.
TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|specs?|e2e|testing|fixtures?)(?:/|$)"
    r"|(?:^|/)(?:test_[^/]*|[^/]*_test\.py|[^/]*\.(?:test|spec)\.[cm]?[jt]sx?)$",
    re.I,
)


def is_test_path(filepath: str) -> bool:
    return bool(TEST_PATH_RE.search(filepath.replace("\\", "/")))


EXT_LANG = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript",
    ".ts": "javascript", ".tsx": "javascript", ".mjs": "javascript",
    ".java": "java", ".php": "php", ".c": "c", ".h": "c",
    ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp",
    # 확장 언어 지원 (v7.1)
    ".go":      "go",
    ".cs":      "csharp",
    ".rb":      "ruby",
    ".rs":      "rust",
    ".kt":      "kotlin",
    ".kts":     "kotlin",
    ".swift":   "swift",
    ".scala":   "scala",
    ".graphql": "graphql",
    ".gql":     "graphql",
    # IaC 파일
    ".dockerfile": "iac", ".tf": "iac", ".yaml": "iac", ".yml": "iac",
    ".json": "iac", ".xml": "iac", ".gradle": "iac",
}
IAC_FILENAMES = {"Dockerfile", "docker-compose.yml", "docker-compose.yaml",
                 ".github", "pom.xml", "build.gradle", "package.json",
                 "requirements.txt", "Gemfile", "go.mod", "Cargo.toml"}

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


@dataclass
class Finding:
    """탐지된 취약점 인스턴스"""
    finding_id: str           # 고유 ID (파일+라인+규칙의 SHA-256)
    rule_id: str
    rule_name: str            # KISA 보안약점 한국어명
    severity: str
    confidence: str
    engine_tier: str          # L1 / L2
    # 위치
    filepath: str
    line: int
    line_content: str
    # 컴플라이언스 메타데이터
    kisa_code: str
    kisa_category: str
    owasp_2025: str
    cwe_ids: List[str]
    isms_p_control: str
    # 상세
    message: str
    fix_guide: str
    references: List[str]
    cvss_base: float
    # 워크플로우 상태 (ISMS-P 2.9.4)
    status: str = "OPEN"      # OPEN | REVIEWING | TO_FIX | IGNORED | FIXED
    language: str = ""
    # L2 테인트 경로
    taint_path: Optional[List[str]] = field(default=None)

    def to_dict(self) -> Dict:
        return {
            "finding_id":    self.finding_id,
            "rule_id":       self.rule_id,
            "rule_name":     self.rule_name,
            "severity":      self.severity,
            "confidence":    self.confidence,
            "engine_tier":   self.engine_tier,
            "filepath":      self.filepath,
            "line":          self.line,
            "line_content":  self.line_content,
            "kisa_code":     self.kisa_code,
            "kisa_category": self.kisa_category,
            "owasp_2025":    self.owasp_2025,
            "cwe_ids":       self.cwe_ids,
            "isms_p_control":self.isms_p_control,
            "message":       self.message,
            "fix_guide":     self.fix_guide,
            "references":    self.references,
            "cvss_base":     self.cvss_base,
            "status":        self.status,
            "language":      self.language,
            "taint_path":    self.taint_path or [],
        }


def _make_finding_id(filepath: str, line: int, rule_id: str) -> str:
    """재현 가능한 고유 Finding ID (CC인증 무결성 요건)"""
    raw = f"{filepath}:{line}:{rule_id}"
    return "FID-" + hashlib.sha256(raw.encode()).hexdigest()[:12].upper()


def build_content_map(fps: list) -> dict:
    """파일 경로 목록 → {경로: 내용} 맵 (에이전트 6·8·9 입력용)."""
    m = {}
    for fp in fps:
        try:
            m[fp] = Path(fp).read_text(encoding="utf-8", errors="replace")
        except Exception:
            m[fp] = ""
    return m


def _detect_lang(filepath: str) -> Optional[str]:
    p = Path(filepath)
    # 파일명 기반 IaC 탐지
    if p.name in IAC_FILENAMES or p.name.startswith("Dockerfile"):
        return "iac"
    if p.suffix.lower() in (".yaml", ".yml"):
        if ".github" in str(p) or "ci" in p.name.lower() or "workflow" in p.name.lower():
            return "iac"
    return EXT_LANG.get(p.suffix.lower())


def _is_comment(line: str, lang: str) -> bool:
    s = line.strip()
    if lang == "python" and s.startswith("#"):
        return True
    if lang in ("java", "javascript", "c", "cpp", "php"):
        return s.startswith("//") or s.startswith("*") or s.startswith("/*")
    return False


# 룰·패턴 수(L1 214 + Ultra 475 …)가 `re` 모듈의 내부 컴파일 캐시(512)를 넘어
# 파일마다 `re.compile` 이 다시 일어난다. 패턴 문자열 → 컴파일 결과를 모듈 전역에 캐시한다.
# 컴파일 실패(`re.error`)도 None 으로 캐시해 같은 패턴을 반복해 시도하지 않는다.
_PATTERN_FLAGS = re.IGNORECASE | re.MULTILINE
_PATTERN_CACHE: Dict[str, Optional[re.Pattern]] = {}


def _compiled_pattern(pattern: str) -> Optional[re.Pattern]:
    """I/M 플래그 정규식 컴파일 캐시(읽기 전용으로만 쓴다 — `Pattern.search` 는 스레드 안전)."""
    try:
        return _PATTERN_CACHE[pattern]
    except KeyError:
        pass
    try:
        compiled = re.compile(pattern, _PATTERN_FLAGS)
    except re.error:
        compiled = None
    _PATTERN_CACHE[pattern] = compiled
    return compiled


# ─────────────────────────────────────────────────────────────────
# L1 Engine: 초고속 AST/패턴 기반 (Semgrep 방식)
# ─────────────────────────────────────────────────────────────────
class L1Engine:
    """
    Semgrep Core 아키텍처 참조 - 빌드 불필요, 불완전 코드도 분석
    단일 파일 스코프 패턴 매칭 + Python AST 심층 분석
    """

    def __init__(self, rules: Optional[List[Dict]] = None):
        # rules=None 이면 매 파일마다 active_rules() 를 읽는다(호출자가 룰셋을 바꿀 수 있다).
        self.rules = rules

    def rules_in_effect(self) -> List[Dict]:
        return self.rules if self.rules is not None else active_rules()

    def analyze(self, filepath: str, content: str, language: str,
                non_code: Optional[set] = None) -> List[Finding]:
        findings = []
        lines = content.splitlines()
        in_tests = is_test_path(filepath)
        # 주석·docstring 은 실행되지 않는다 — 룰 설명을 적어 둔 줄을 취약 코드로 세지 않는다.
        # 파일당 한 번만 계산한다(예전에는 룰×패턴×줄마다 `_is_comment` 를 다시 불렀다).
        if non_code is None:
            non_code = suppression.non_code_lines(content, language)
        comment_lines = {i for i, line in enumerate(lines, 1) if _is_comment(line, language)}
        skip_lines = set(non_code) | comment_lines
        # 파일 머리의 `nextsast:ignore-file` 표시가 있으면 그 룰은 이 파일 전체를 건너뛴다.
        header_has_file_marker = "nextsast:ignore-file" in "\n".join(lines[:suppression.FILE_MARKER_WINDOW]).lower()

        for rule in self.rules_in_effect():
            tier = rule.get("engine_tier", "L1")
            if tier == "L2":
                continue  # L2는 L2Engine에서 처리

            langs = rule.get("languages", [])
            if "all" not in langs and language not in langs:
                continue

            # 룰이 `skip_test_paths` 를 선언하면 테스트·시험 코드는 대상이 아니다
            # (예: KR-GOV-KISA-4-03-ASSERT — 테스트의 assert 는 정상 코드다).
            if in_tests and rule.get("skip_test_paths"):
                continue
            if header_has_file_marker and suppression.file_ignores(content, rule["id"]):
                continue

            patterns = rule.get("patterns", {})
            applicable = []
            if language in patterns:
                applicable.extend(patterns[language])
            if "all" in patterns:
                applicable.extend(patterns["all"])
            if not applicable:
                continue

            filters = match_filters.names_for(rule)
            seen = set()
            for pat in applicable:
                compiled = _compiled_pattern(pat)
                if compiled is None:
                    continue
                for i, line in enumerate(lines, 1):
                    if i in seen or i in skip_lines:
                        continue
                    m = compiled.search(line)
                    if m:
                        # 사람이 남긴 봐주기 표시와, 주석 꼬리 안의 매칭은 finding 이 아니다.
                        if suppression.line_ignores(line, rule["id"]):
                            continue
                        if suppression.match_in_comment(line, m.start(), language):
                            continue
                        # 정규식이 맞아도 문맥 필터가 '오탐'이라고 하면 버린다.
                        if filters and not match_filters.check(
                                filters, line, m,
                                {"lines": lines, "idx": i - 1, "language": language,
                                 "filepath": filepath}):
                            continue
                        meta = rule.get("metadata", {})
                        fid = _make_finding_id(filepath, i, rule["id"])
                        # 문맥에 따라 심각도를 낮추는 훅(예: 애니메이션용 Math.random() → LOW)
                        sev = match_filters.severity_for(
                            filters, line, m,
                            {"lines": lines, "idx": i - 1, "language": language,
                             "filepath": filepath}) or rule.get("severity", "MEDIUM")
                        findings.append(Finding(
                            finding_id=fid,
                            rule_id=rule["id"],
                            rule_name=meta.get("kisa_code", "") + " " + rule["id"].split("-")[-2] if "-" in rule["id"] else rule["id"],
                            severity=sev,
                            confidence=rule.get("confidence", "MEDIUM"),
                            engine_tier="L1",
                            filepath=filepath,
                            line=i,
                            line_content=line.strip()[:120],
                            kisa_code=meta.get("kisa_code", ""),
                            kisa_category=meta.get("kisa_category", ""),
                            owasp_2025=meta.get("owasp_2025", ""),
                            cwe_ids=meta.get("cwe_ids", []),
                            isms_p_control=meta.get("isms_p_control", "2.9.4"),
                            message=rule.get("message", ""),
                            fix_guide=meta.get("fix_guide", ""),
                            references=meta.get("references", []),
                            cvss_base=meta.get("cvss_base", 5.0),
                            language=language,
                        ))
                        seen.add(i)

        # Python AST 보강 분석 (assert 남용 — 테스트 코드는 정상 사용이므로 건너뛴다)
        if language == "python" and not in_tests and not suppression.file_ignores(
                content, "KR-GOV-KISA-4-03-ASSERT"):
            findings.extend(self._python_ast(filepath, content, lines))

        return findings

    def _python_ast(self, filepath: str, content: str, lines: list) -> List[Finding]:
        results = []
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return results

        class Visitor(ast.NodeVisitor):
            def __init__(self):
                self.issues = []

            def visit_Call(self, node):
                name = ""
                if isinstance(node.func, ast.Name):
                    name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    name = node.func.attr
                lnum = getattr(node, "lineno", 0)
                line_c = lines[lnum - 1].strip() if lnum > 0 and lnum <= len(lines) else ""

                # assert → 보안 검증 오용
                if name == "assert":
                    self.issues.append(("KISA-4-03-ASSERT", "MEDIUM", lnum, line_c,
                                        "KISA-4-03", "에러 처리", "A10:2025 - Mishandling of Exceptional Conditions",
                                        ["CWE-617"], "assert 문은 Python -O 플래그로 무시됩니다. if/raise로 대체하십시오."))
                self.generic_visit(node)

            def visit_Assert(self, node):
                lnum = getattr(node, "lineno", 0)
                line_c = lines[lnum - 1].strip() if lnum > 0 and lnum <= len(lines) else ""
                self.issues.append(("KISA-4-03-ASSERT", "MEDIUM", lnum, line_c,
                                    "KISA-4-03", "에러 처리", "A10:2025 - Mishandling of Exceptional Conditions",
                                    ["CWE-617"], "assert 문 보안 검증 오용 - if/raise로 대체하십시오."))
                self.generic_visit(node)

        v = Visitor()
        v.visit(tree)
        for (rid, sev, ln, lc, kcode, kcat, owasp, cwes, fix) in v.issues:
            if ln > 0 and ln <= len(lines) and suppression.line_ignores(lines[ln - 1], "KR-GOV-" + rid):
                continue
            fid = _make_finding_id(filepath, ln, rid)
            results.append(Finding(
                finding_id=fid, rule_id="KR-GOV-" + rid, rule_name=rid,
                severity=sev, confidence="HIGH", engine_tier="L1-AST",
                filepath=filepath, line=ln, line_content=lc,
                kisa_code=kcode, kisa_category=kcat, owasp_2025=owasp,
                cwe_ids=cwes, isms_p_control="2.9.4",
                message=fix, fix_guide=fix, references=[], cvss_base=5.5,
                language="python",
            ))
        return results


# ─────────────────────────────────────────────────────────────────
# L2 Engine: 심층 테인트/데이터플로우 (CodeQL 방식)
# ─────────────────────────────────────────────────────────────────
class L2Engine:
    """
    CodeQL 관계형 DB 아키텍처 참조
    크로스 파일 테인트 추적 시뮬레이션
    Source → Propagation → Sanitizer 검사 → Sink 도달 탐지
    """

    def __init__(self, rules: Optional[List[Dict]] = None):
        self.rules = rules

    def rules_in_effect(self) -> List[Dict]:
        return self.rules if self.rules is not None else active_rules()

    def analyze_project(self, files_content: Dict[str, Tuple[str, str]]) -> List[Finding]:
        """
        files_content: {filepath: (language, content)}
        """

        # 1. 소스(Source) 및 싱크(Sink) 매핑 구축
        source_map = defaultdict(list)   # 변수명 → [(파일, 라인, 값)]
        sinkfindings = []

        l2_rules = [r for r in self.rules_in_effect() if r.get("engine_tier") == "L2"]

        for filepath, (lang, content) in files_content.items():
            lines = content.splitlines()
            for rule in l2_rules:
                langs = rule.get("languages", [])
                if "all" not in langs and lang not in langs:
                    continue

                sources = rule.get("taint_sources", [])
                sinks   = rule.get("taint_sinks", [])

                for i, line in enumerate(lines, 1):
                    if _is_comment(line, lang):
                        continue
                    # Source 탐지: 외부 입력 흐름 시작점
                    for src in sources:
                        if re.search(rf'\b{re.escape(src)}\b', line, re.IGNORECASE):
                            # 변수 할당 패턴 추출
                            m = re.search(r'(\w+)\s*=\s*.*' + re.escape(src), line)
                            if m:
                                var = m.group(1)
                                source_map[var].append((filepath, i, src))

                    # Sink 탐지: 위험한 함수 호출
                    for sink in sinks:
                        sink_pat = re.escape(sink.split(".")[-1])
                        if re.search(rf'\b{sink_pat}\s*\(', line, re.IGNORECASE):
                            # 소스 변수가 Sink 인수에 있는지 확인
                            for var, src_list in source_map.items():
                                if re.search(rf'\b{re.escape(var)}\b', line):
                                    taint_path = [
                                        f"{sf}:{sl} [source: {sv}]"
                                        for sf, sl, sv in src_list
                                    ] + [f"{filepath}:{i} [sink: {sink}]"]

                                    meta = rule.get("metadata", {})
                                    fid = _make_finding_id(filepath, i, rule["id"] + "-L2")
                                    sinkfindings.append(Finding(
                                        finding_id=fid,
                                        rule_id=rule["id"] + "-L2-TAINT",
                                        rule_name=f"[L2 테인트추적] {meta.get('kisa_code','')}: {rule['id']}",
                                        severity=rule.get("severity", "HIGH"),
                                        confidence="HIGH",
                                        engine_tier="L2",
                                        filepath=filepath,
                                        line=i,
                                        line_content=line.strip()[:120],
                                        kisa_code=meta.get("kisa_code", ""),
                                        kisa_category=meta.get("kisa_category", ""),
                                        owasp_2025=meta.get("owasp_2025", ""),
                                        cwe_ids=meta.get("cwe_ids", []),
                                        isms_p_control=meta.get("isms_p_control", "2.9.4"),
                                        message=f"[크로스파일 테인트 추적] {rule.get('message', '')}",
                                        fix_guide=meta.get("fix_guide", ""),
                                        references=meta.get("references", []),
                                        cvss_base=meta.get("cvss_base", 7.0),
                                        language=lang,
                                        taint_path=taint_path,
                                    ))

        return sinkfindings


# ─────────────────────────────────────────────────────────────────
# Hybrid Runner: L1 + L2 오케스트레이터
# ─────────────────────────────────────────────────────────────────
class HybridRunner:
    def __init__(self, enable_l2: bool = True, verbose: bool = False,
                 rules: Optional[List[Dict]] = None):
        # rules=None → rules.rule_set.RULE_SET 을 호출 시점에 따른다(기본 66개).
        # 명시하면 그 룰셋만 쓴다(`get_all_rules()` 171개 등).
        self.l1 = L1Engine(rules)
        self.l2 = L2Engine(rules)
        self.enable_l2 = enable_l2
        self.verbose = verbose

    def rules_in_effect(self) -> List[Dict]:
        return self.l1.rules_in_effect()

    def _scan_l1_file(self, fp: str):
        """파일 하나의 L1 스캔 — (언어, 내용, non_code 줄, Finding 목록) 또는 None.

        `scan_files`·`scan_core` 가 같은 파일 읽기·언어 감지·non_code 계산을 공유한다.
        """
        lang = _detect_lang(fp)
        if not lang:
            return None
        try:
            with open(fp, encoding="utf-8", errors="replace") as f:
                content = f.read()
        except (IOError, OSError):
            return None
        if not content.strip():
            return None
        non_code = suppression.non_code_lines(content, lang)
        findings = self.l1.analyze(fp, content, lang, non_code=non_code)
        return lang, content, non_code, findings

    def scan_files(self, filepaths: List[str]) -> Tuple[List[Dict], Dict]:
        """전체 파일 스캔 → Finding dict 리스트 + 통계"""
        start = time.time()
        allfindings: List[Finding] = []
        files_content: Dict[str, Tuple[str, str]] = {}

        # L1 스캔
        for fp in filepaths:
            scanned = self._scan_l1_file(fp)
            if scanned is None:
                continue
            lang, content, _non_code, findings = scanned
            files_content[fp] = (lang, content)
            allfindings.extend(findings)

        # L2 심층 테인트 추적
        if self.enable_l2 and len(files_content) > 0:
            l2findings = self.l2.analyze_project(files_content)
            # L1과 중복 위치 제거
            l1_positions = {(f.filepath, f.line) for f in allfindings}
            for lf in l2findings:
                if (lf.filepath, lf.line) not in l1_positions:
                    allfindings.append(lf)

        # 심각도 정렬
        allfindings.sort(key=lambda x: SEV_ORDER.get(x.severity, 5))

        # 중복 Finding ID 제거
        seen_ids = set()
        unique = []
        for f in allfindings:
            if f.finding_id not in seen_ids:
                seen_ids.add(f.finding_id)
                unique.append(f)

        elapsed = round(time.time() - start, 3)
        stats = self._build_stats(unique, filepaths, elapsed)
        return [f.to_dict() for f in unique], stats

    def _build_stats(self, findings: List[Finding], files: List[str], elapsed: float) -> Dict:
        sev_count = defaultdict(int)
        kisa_count = defaultdict(int)
        owasp_count = defaultdict(int)
        lang_count = defaultdict(int)
        l1_count = l2_count = 0

        for f in findings:
            sev_count[f.severity] += 1
            if f.kisa_code:
                kisa_count[f.kisa_code] += 1
            if f.owasp_2025:
                key = f.owasp_2025.split(" - ")[0]
                owasp_count[key] += 1
            lang_count[f.language] += 1
            if "L2" in f.engine_tier:
                l2_count += 1
            else:
                l1_count += 1

        risk_score = max(0, 100
            - sev_count["CRITICAL"] * 25
            - sev_count["HIGH"] * 10
            - sev_count["MEDIUM"] * 3
            - sev_count["LOW"] * 1)

        return {
            "totalfindings":   len(findings),
            "files_scanned":    len(files),
            "elapsed_seconds":  elapsed,
            "risk_score":       risk_score,
            "by_severity":      dict(sev_count),
            "by_kisa":          dict(kisa_count),
            "by_owasp_2025":    dict(owasp_count),
            "by_language":      dict(lang_count),
            "l1_count":         l1_count,
            "l2_count":         l2_count,
        }


# ─────────────────────────────────────────────────────────────────
# 핵심 스캔 경로와 파일 단위 샤딩 멀티프로세스 스캔 (`main.py scan --workers N`)
# ─────────────────────────────────────────────────────────────────
def _scan_file_both(fp: str, runner: HybridRunner, eng):
    """한 파일을 L1 → Ultra 로 스캔해 (L1 finding dict, Ultra finding dict) 를 돌려준다.

    L1 이 계산한 `non_code` 줄 집합을 Ultra 와 공유한다 — 단, Ultra 가 읽는 내용
    (errors="ignore")이 L1 내용(errors="replace")과 같고 두 엔진의 주석 규칙
    프로파일이 같을 때만이다. 그 밖에는 Ultra 가 스스로 계산한다(기존과 동일).
    """
    l1_findings: List[Dict] = []
    l1_content = None
    l1_non_code = None
    l1_lang = None
    scanned = runner._scan_l1_file(fp)
    if scanned is not None:
        l1_lang, l1_content, l1_non_code, findings = scanned
        l1_findings = [f.to_dict() for f in findings]

    if eng is None:
        return l1_findings, []

    # Ultra — UltraRulesEngine.scan_file 과 같은 파일 읽기·언어 감지 경로를 쓴다.
    try:
        with open(fp, encoding="utf-8", errors="ignore") as f:
            text = f.read()
    except OSError:
        return l1_findings, []
    language = eng._detect_language(fp)
    shared = None
    if (l1_content is not None and text == l1_content
            and suppression.comment_profile(l1_lang) == suppression.comment_profile(language)):
        shared = l1_non_code
    return l1_findings, eng.scan_text(text, language, fp, non_code=shared)


def _l1_sort_dedupe(findings: List[Dict]) -> List[Dict]:
    """HybridRunner.scan_files 마무리와 같은 순서 — 심각도 안정 정렬 + finding_id 중복 제거."""
    ordered = sorted(findings, key=lambda x: SEV_ORDER.get(x.get("severity", "MEDIUM"), 5))
    seen = set()
    out: List[Dict] = []
    for f in ordered:
        fid = f.get("finding_id")
        if fid in seen:
            continue
        seen.add(fid)
        out.append(f)
    return out


_PARALLEL_RUNNER: Optional[HybridRunner] = None
_PARALLEL_ULTRA = None


def _parallel_worker_init(rules):
    global _PARALLEL_RUNNER, _PARALLEL_ULTRA
    if rules is not None:
        rule_registry.RULE_SET = list(rules)
    from rules.world_class import get_ultra_engine
    _PARALLEL_RUNNER = HybridRunner(enable_l2=False)
    _PARALLEL_ULTRA = get_ultra_engine()


def _parallel_scan_shard(shard: List[str]):
    runner, eng = _PARALLEL_RUNNER, _PARALLEL_ULTRA
    return [_scan_file_both(fp, runner, eng) for fp in shard]


def scan_core(filepaths: List[str], workers: int = 1, enable_l2: bool = False,
              rules: Optional[List[Dict]] = None, use_ultra: bool = True):
    """`main.py scan` 핵심 경로 — L1 → (선택) L2 → Ultra → L1 정렬·중복 제거.

    반환: (L1 findings(dict, 정렬·중복제거), Ultra findings(dict, 파일 순서)).
    `workers > 1` 이면 파일을 N 조각으로 나눠 프로세스 풀에서 스캔한 뒤 원래 파일
    순서로 이어 붙여, 단일 워커와 탐지 결과·순서가 같게 만든다.
    """
    files = list(filepaths)
    runner = HybridRunner(enable_l2=False)
    eng = None
    if use_ultra:
        from rules.world_class import get_ultra_engine
        eng = get_ultra_engine()

    w = max(1, int(workers or 1))
    l1_raw: List[Dict] = []
    ultra_findings: List[Dict] = []
    if w > 1 and len(files) > 1:
        import multiprocessing as mp
        rule_snapshot = list(rules if rules is not None else active_rules())
        ctx = mp.get_context("fork") if "fork" in mp.get_all_start_methods() else mp.get_context()
        chunks = [files[i::w] for i in range(w)]
        with ctx.Pool(processes=min(w, len(files)), initializer=_parallel_worker_init,
                      initargs=(rule_snapshot,)) as pool:
            parts = pool.map(_parallel_scan_shard, chunks)
        by_index: Dict[int, tuple] = {}
        for k, part in enumerate(parts):
            for j, pair in enumerate(part):
                by_index[k + j * w] = pair
        for idx in range(len(files)):
            l1_part, ultra_part = by_index[idx]
            l1_raw.extend(l1_part)
            if use_ultra:
                ultra_findings.extend(ultra_part)
    else:
        for fp in files:
            l1_part, ultra_part = _scan_file_both(fp, runner, eng)
            l1_raw.extend(l1_part)
            if use_ultra:
                ultra_findings.extend(ultra_part)

    # L2 심층 테인트 추적 — 크로스 파일이라 부모 프로세스에서 파일 순서대로 돈다.
    if enable_l2 and files:
        files_content: Dict[str, Tuple[str, str]] = {}
        for fp in files:
            lang = _detect_lang(fp)
            if not lang:
                continue
            try:
                with open(fp, encoding="utf-8", errors="replace") as f:
                    content = f.read()
            except (IOError, OSError):
                continue
            if not content.strip():
                continue
            files_content[fp] = (lang, content)
        if files_content:
            l2_findings = runner.l2.analyze_project(files_content)
            l1_positions = {(f["filepath"], f["line"]) for f in l1_raw}
            for lf in l2_findings:
                d = lf.to_dict()
                if (d["filepath"], d["line"]) not in l1_positions:
                    l1_raw.append(d)

    return _l1_sort_dedupe(l1_raw), ultra_findings
