"""
reliability/reliability_engine.py — NextSAST v7.1 신뢰성 분석 엔진
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Agent-8 Platform & Reliability Guard의 정적 분석 레이어

탐지 항목:
  - Circuit Breaker 미적용
  - Retry 스톰 (무한 재시도 / 백오프 없음)
  - Timeout 미설정
  - 오류 묵살 (bare except + pass / catch Exception: pass)
  - 동기 블로킹 I/O in async 컨텍스트
  - 페일오버 없는 단일 장애점 (SPOF)
  - Graceful Shutdown 미구현
  - Rate Limit 미적용
  - Health Check 엔드포인트 부재
  - 메모리 누수 패턴 (무한 컬렉션 증가)
  - DB 연결 풀 미설정
  - 로그 레벨 설정 누락

DORA 메트릭 예측:
  - Deployment Frequency 영향 패턴
  - Change Failure Rate 위험 코드
  - Mean Time to Recovery 저하 패턴
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional


# ── 신뢰성 규칙 정의 ──────────────────────────────────────────────────────────

@dataclass
class ReliabilityRule:
    rule_id:      str
    name:         str
    severity:     str        # CRITICAL / HIGH / MEDIUM / LOW
    pattern:      str        # 정규식
    description:  str
    fix_guide:    str
    dora_impact:  str        # deployment_frequency / change_failure_rate / mttr / lead_time
    category:     str        # circuit_breaker / retry / timeout / error_handling / ...


RELIABILITY_RULES: List[ReliabilityRule] = [

    # ── Timeout ──────────────────────────────────────────────────────────────
    ReliabilityRule(
        "REL-001", "HTTP 클라이언트 timeout 미설정", "HIGH",
        r"requests\.(?:get|post|put|delete|patch|head|request)\s*\((?![^)]*\btimeout\b)[^)]*\)",
        "timeout 없는 HTTP 요청은 무기한 대기하여 스레드 고갈을 유발합니다.",
        "requests.get(url, timeout=(3.05, 30)) 형태로 연결/읽기 타임아웃을 설정하십시오.",
        "change_failure_rate", "timeout",
    ),
    ReliabilityRule(
        "REL-002", "DB 쿼리 timeout 미설정", "HIGH",
        r"\.execute\s*\([^)]*\)(?![^)]*timeout)(?!.*timeout)",
        "DB 쿼리에 timeout이 없으면 느린 쿼리가 커넥션 풀을 소진합니다.",
        "cursor.execute(sql, timeout=30) 또는 DB 드라이버별 쿼리 타임아웃을 설정하십시오.",
        "change_failure_rate", "timeout",
    ),
    ReliabilityRule(
        "REL-003", "asyncio.wait_for 없는 비동기 대기", "MEDIUM",
        r"await\s+(?:asyncio\.sleep|asyncio\.gather)\s*\(",
        "비동기 작업에 타임아웃이 없으면 이벤트 루프가 무기한 블로킹될 수 있습니다.",
        "asyncio.wait_for(coro, timeout=30) 로 감싸십시오.",
        "change_failure_rate", "timeout",
    ),

    # ── Retry ────────────────────────────────────────────────────────────────
    ReliabilityRule(
        "REL-010", "무한 재시도 (while True + 예외)", "CRITICAL",
        r"while\s+True\s*:[\s\S]{0,300}except[\s\S]{0,50}continue",
        "백오프 없는 무한 재시도는 Retry Storm을 일으켜 의존 서비스를 마비시킵니다.",
        "tenacity 또는 backoff 라이브러리로 지수 백오프와 최대 재시도 횟수를 설정하십시오.",
        "change_failure_rate", "retry",
    ),
    ReliabilityRule(
        "REL-011", "재시도 횟수 과다 (>=10)", "HIGH",
        r"(?:max_retries|retries|MAX_RETRY|retry_count)\s*[=:]\s*(?:[1-9][0-9]+|\d{2,})",
        "재시도 횟수가 10 이상이면 장애 전파가 지연되고 리소스가 낭비됩니다.",
        "재시도 횟수를 3~5회로 제한하고 지수 백오프를 적용하십시오.",
        "mttr", "retry",
    ),
    ReliabilityRule(
        "REL-012", "재시도 시 sleep 없음 (즉각 재시도)", "MEDIUM",
        r"for\s+\w+\s+in\s+range\s*\([2-9]\)[\s\S]{0,200}except[\s\S]{0,100}continue",
        "즉각 재시도는 일시적 장애에 효과가 없고 부하만 증가시킵니다.",
        "time.sleep(2 ** attempt) 형태로 지수 백오프를 추가하십시오.",
        "change_failure_rate", "retry",
    ),

    # ── Circuit Breaker ───────────────────────────────────────────────────────
    ReliabilityRule(
        "REL-020", "Circuit Breaker 미적용 (외부 호출)", "HIGH",
        r"requests\.\w+\s*\(.*\)(?![\s\S]{0,500}(?:circuit|CircuitBreaker|pybreaker|resilience))",
        "Circuit Breaker 없는 외부 서비스 호출은 장애 연쇄(Cascade Failure)를 유발합니다.",
        "pybreaker, resilience4j 또는 직접 구현한 Circuit Breaker로 외부 호출을 보호하십시오.",
        "change_failure_rate", "circuit_breaker",
    ),
    ReliabilityRule(
        "REL-021", "Fallback 없는 외부 서비스 호출", "MEDIUM",
        r"(?:requests|httpx|aiohttp)\.(?:get|post)\s*\([^)]+\)(?![\s\S]{0,200}(?:fallback|default|cached))",
        "외부 서비스 장애 시 fallback 응답이 없으면 전체 기능이 중단됩니다.",
        "캐시 반환, 기본값, 또는 graceful degradation 로직을 추가하십시오.",
        "mttr", "circuit_breaker",
    ),

    # ── 오류 묵살 ─────────────────────────────────────────────────────────────
    ReliabilityRule(
        "REL-030", "Bare except: pass (오류 완전 묵살)", "HIGH",
        r"except\s*(?:Exception|BaseException)?\s*(?:as\s+\w+)?\s*:\s*\n\s*pass",
        "예외를 묵살하면 장애가 숨겨져 디버깅이 불가능하고 데이터 정합성이 깨집니다.",
        "최소한 logger.exception('오류') 로 기록하거나 적절히 재처리하십시오.",
        "mttr", "error_handling",
    ),
    ReliabilityRule(
        "REL-031", "except: pass (광범위 오류 무시)", "HIGH",
        r"^\s*except\s*:\s*\n\s*pass",
        "범용 except:pass는 KeyboardInterrupt 등 심각한 예외도 무시합니다.",
        "except (SpecificError, AnotherError) as e: logger.error(...) 형태로 구체화하십시오.",
        "mttr", "error_handling",
    ),
    ReliabilityRule(
        "REL-032", "오류 로그 없는 except 블록", "MEDIUM",
        r"except\s+\w+(?:\s+as\s+\w+)?\s*:\s*\n(?!\s*(?:log|logger|print|raise|sys\.))",
        "예외 처리에 로그가 없으면 프로덕션 장애 원인 파악이 어렵습니다.",
        "except 블록에 logger.exception() 또는 logger.error()를 추가하십시오.",
        "mttr", "error_handling",
    ),

    # ── Graceful Shutdown ─────────────────────────────────────────────────────
    ReliabilityRule(
        "REL-040", "SIGTERM 핸들러 미설정", "MEDIUM",
        r"if\s+__name__\s*==\s*[\"']__main__[\"'][\s\S]{0,500}(?:app\.run|uvicorn|serve)(?![\s\S]{0,1000}SIGTERM)",
        "SIGTERM 핸들러가 없으면 K8s/컨테이너 종료 시 진행 중인 요청이 유실됩니다.",
        "signal.signal(signal.SIGTERM, graceful_shutdown) 핸들러를 등록하십시오.",
        "deployment_frequency", "graceful_shutdown",
    ),

    # ── 메모리 누수 ──────────────────────────────────────────────────────────
    ReliabilityRule(
        "REL-050", "클래스 변수에 무한 리스트 축적", "MEDIUM",
        r"self\.\w+\.append\((?!.*\bif\b.*\blen\b)",
        "append 전 크기 제한이 없으면 장기 실행 시 OOM이 발생합니다.",
        "maxlen=N을 가진 collections.deque 또는 크기 제한 로직을 추가하십시오.",
        "change_failure_rate", "memory",
    ),
    ReliabilityRule(
        "REL-051", "글로벌 딕셔너리 무한 증가", "MEDIUM",
        r"^(?!\s*#)\s*\w+\s*=\s*\{\}(?![\s\S]{0,200}\.pop\(|\.clear\(|maxsize)",
        "클래스/모듈 수준 딕셔너리가 정리 없이 계속 증가하면 메모리 누수가 됩니다.",
        "TTL 캐시(cachetools.TTLCache) 또는 주기적 .clear() 호출을 추가하십시오.",
        "change_failure_rate", "memory",
    ),

    # ── 동기 블로킹 in async ──────────────────────────────────────────────────
    ReliabilityRule(
        "REL-060", "async 함수 내 time.sleep (블로킹)", "HIGH",
        r"async\s+def\s+\w+[\s\S]{0,500}time\.sleep\s*\(",
        "async 함수 내 time.sleep은 이벤트 루프를 블로킹하여 모든 코루틴을 멈춥니다.",
        "await asyncio.sleep(n) 으로 교체하십시오.",
        "change_failure_rate", "async_blocking",
    ),
    ReliabilityRule(
        "REL-061", "async 함수 내 동기 DB 호출", "HIGH",
        r"async\s+def[\s\S]{0,500}(?:cursor\.execute|session\.query|db\.find)\s*\(",
        "async 컨텍스트에서 동기 DB 드라이버 사용은 이벤트 루프를 블로킹합니다.",
        "asyncpg, motor, aiomysql 등 비동기 DB 드라이버로 교체하십시오.",
        "change_failure_rate", "async_blocking",
    ),

    # ── Rate Limiting ─────────────────────────────────────────────────────────
    ReliabilityRule(
        "REL-070", "Rate Limit 없는 공개 API 엔드포인트", "MEDIUM",
        r"@(?:app|router)\.(?:get|post|put|delete)\s*\([^)]+\)(?![\s\S]{0,300}(?:limit|throttle|rate))",
        "Rate Limit 없는 API는 DoS 공격이나 클라이언트 버그로 과부하가 됩니다.",
        "slowapi, flask-limiter 또는 API Gateway 레벨의 Rate Limiting을 적용하십시오.",
        "change_failure_rate", "rate_limiting",
    ),

    # ── DB 연결 풀 ────────────────────────────────────────────────────────────
    ReliabilityRule(
        "REL-080", "요청마다 DB 연결 생성", "HIGH",
        r"(?:psycopg2|pymysql|sqlite3)\.connect\s*\(",
        "요청마다 DB 연결을 생성하면 커넥션 풀이 소진되고 지연이 폭증합니다.",
        "SQLAlchemy 연결 풀 또는 pgbouncer를 사용하여 연결을 재사용하십시오.",
        "change_failure_rate", "connection_pool",
    ),

    # ── Health Check ──────────────────────────────────────────────────────────
    ReliabilityRule(
        "REL-090", "Health Check 엔드포인트 부재", "LOW",
        r"@(?:app|router)\.(?:get|post)\s*\([^)]*\)(?![\s\S]{0,2000}(?:/health|/ping|/readyz|/livez))",
        "Health Check 없으면 K8s/로드밸런서가 장애 인스턴스를 감지하지 못합니다.",
        "GET /health 엔드포인트를 구현하고 Kubernetes livenessProbe에 연결하십시오.",
        "deployment_frequency", "health_check",
    ),

    # ── Logging ───────────────────────────────────────────────────────────────
    ReliabilityRule(
        "REL-095", "print로 운영 로그 대체", "LOW",
        r"^\s*print\s*\((?!.*#\s*debug)",
        "print는 로그 레벨, 타임스탬프, 구조화가 없어 운영 환경에 부적합합니다.",
        "logging.getLogger(__name__) 또는 structlog으로 교체하십시오.",
        "mttr", "logging",
    ),
    ReliabilityRule(
        "REL-096", "로거 설정 없이 basicConfig 사용", "LOW",
        r"logging\.basicConfig\s*\(",
        "basicConfig는 루트 로거를 변경하여 라이브러리 로그와 충돌할 수 있습니다.",
        "dictConfig 또는 fileConfig로 로거를 명시적으로 설정하십시오.",
        "mttr", "logging",
    ),
]


# ── DORA 영향 매핑 ────────────────────────────────────────────────────────────

DORA_LABELS = {
    "deployment_frequency": "배포 빈도 저하",
    "change_failure_rate":  "변경 실패율 증가",
    "mttr":                 "복구 시간 증가 (MTTR)",
    "lead_time":            "리드 타임 증가",
}


# ── 메인 엔진 ─────────────────────────────────────────────────────────────────

@dataclass
class ReliabilityFinding:
    rule_id:      str
    name:         str
    severity:     str
    category:     str
    dora_impact:  str
    filepath:     str
    line_no:      int
    line_content: str
    description:  str
    fix_guide:    str

    def to_dict(self) -> Dict:
        return {
            "rule_id":      self.rule_id,
            "rule_name":    self.name,
            "severity":     self.severity,
            "category":     f"Reliability/{self.category}",
            "dora_impact":  DORA_LABELS.get(self.dora_impact, self.dora_impact),
            "filepath":     self.filepath,
            "line":         self.line_no,
            "line_content": self.line_content,
            "description":  self.description,
            "fix_guide":    self.fix_guide,
        }


class ReliabilityEngine:
    """
    신뢰성 분석 엔진

    코드베이스에서 신뢰성 안티패턴을 탐지하고
    DORA 메트릭에 미치는 영향을 예측합니다.

    사용 예:
        engine = ReliabilityEngine()
        findings = engine.scan_file("app.py")
        report   = engine.dora_report(findings)
    """

    def __init__(self, rules: Optional[List[ReliabilityRule]] = None):
        self._rules = rules or RELIABILITY_RULES
        # 규칙 컴파일 (성능)
        self._compiled = []
        for rule in self._rules:
            try:
                self._compiled.append((rule, re.compile(rule.pattern, re.MULTILINE)))
            except re.error:
                pass

    # ── 스캔 메서드 ──────────────────────────────────────────────────────────

    def scan_file(self, filepath: str) -> List[ReliabilityFinding]:
        """단일 파일 스캔"""
        p = Path(filepath)
        if not p.is_file():
            return []
        if p.suffix.lower() not in (".py", ".js", ".ts", ".go", ".java"):
            return []
        try:
            content = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []
        return self._scan_content(content, filepath)

    def scan_content_map(self, content_map: Dict[str, str]) -> List[ReliabilityFinding]:
        """복수 파일 딕셔너리 스캔"""
        findings: List[ReliabilityFinding] = []
        for fp, content in content_map.items():
            ext = Path(fp).suffix.lower()
            if ext in (".py", ".js", ".ts", ".go", ".java"):
                findings.extend(self._scan_content(content, fp))
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        findings.sort(key=lambda x: sev_order.get(x.severity, 9))
        return findings

    def scan_path(self, path: str) -> List[ReliabilityFinding]:
        """디렉토리 재귀 스캔"""
        findings: List[ReliabilityFinding] = []
        p = Path(path)
        if p.is_file():
            return self.scan_file(str(p))
        for fp in p.rglob("*.py"):
            findings.extend(self.scan_file(str(fp)))
        return findings

    def _scan_content(self, content: str, filepath: str) -> List[ReliabilityFinding]:
        """내용 스캔 (내부용)"""
        lines    = content.splitlines()
        findings: List[ReliabilityFinding] = []
        seen_rules: Dict[str, bool] = {}

        for rule, rx in self._compiled:
            # 파일 단위: 첫 번째 매칭만
            for i, line in enumerate(lines, 1):
                # 다중행 패턴 처리: 주변 문맥 포함
                window = "\n".join(lines[max(0, i-5):min(len(lines), i+10)])
                if rx.search(window):
                    key = f"{rule.rule_id}:{filepath}"
                    if key not in seen_rules:
                        seen_rules[key] = True
                        findings.append(ReliabilityFinding(
                            rule_id      = rule.rule_id,
                            name         = rule.name,
                            severity     = rule.severity,
                            category     = rule.category,
                            dora_impact  = rule.dora_impact,
                            filepath     = filepath,
                            line_no      = i,
                            line_content = line.strip()[:120],
                            description  = rule.description,
                            fix_guide    = rule.fix_guide,
                        ))
                    break

        return findings

    # ── DORA 리포트 ──────────────────────────────────────────────────────────

    def dora_report(self, findings: List[ReliabilityFinding]) -> Dict:
        """DORA 메트릭 영향 분석 리포트"""
        impact_counts: Dict[str, int] = {}
        impact_sevs:   Dict[str, List[str]] = {}

        for f in findings:
            impact = f.dora_impact
            impact_counts[impact] = impact_counts.get(impact, 0) + 1
            impact_sevs.setdefault(impact, []).append(f.severity)

        # DORA 수준 평가 (Elite / High / Medium / Low)
        def _dora_level(count: int, has_critical: bool) -> str:
            if has_critical or count >= 5:
                return "Low"
            if count >= 3:
                return "Medium"
            if count >= 1:
                return "High"
            return "Elite"

        dora_metrics = {}
        for metric in ["deployment_frequency", "change_failure_rate", "mttr", "lead_time"]:
            count       = impact_counts.get(metric, 0)
            sevs        = impact_sevs.get(metric, [])
            has_crit    = "CRITICAL" in sevs
            dora_metrics[metric] = {
                "label":           DORA_LABELS[metric],
                "finding_count":   count,
                "level":           _dora_level(count, has_crit),
                "has_critical":    has_crit,
            }

        # 카테고리별 집계
        by_cat: Dict[str, int] = {}
        for f in findings:
            by_cat[f.category] = by_cat.get(f.category, 0) + 1

        # 전체 신뢰성 점수 (100점 만점)
        sev_penalty = {"CRITICAL": 20, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
        penalty = sum(sev_penalty.get(f.severity, 0) for f in findings)
        score   = max(0, 100 - penalty)
        grade   = ("A" if score >= 90 else "B" if score >= 75
                   else "C" if score >= 60 else "D" if score >= 40 else "F")

        return {
            "engine":             "Reliability Engine v7.1",
            "reliability_score":  score,
            "reliability_grade":  grade,
            "total_findings":     len(findings),
            "dora_metrics":       dora_metrics,
            "by_category":        by_cat,
            "top_recommendations": self._top_recs(findings),
            "antipatterns": {
                "circuit_breaker_missing": sum(1 for f in findings if f.category == "circuit_breaker"),
                "retry_storm_risk":        sum(1 for f in findings if f.category == "retry"),
                "timeout_missing":         sum(1 for f in findings if f.category == "timeout"),
                "error_swallowed":         sum(1 for f in findings if f.category == "error_handling"),
                "async_blocking":          sum(1 for f in findings if f.category == "async_blocking"),
            },
        }

    def _top_recs(self, findings: List[ReliabilityFinding], n: int = 5) -> List[str]:
        """우선순위 높은 권고사항"""
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        top = sorted(findings, key=lambda x: sev_order.get(x.severity, 9))
        seen: Dict[str, bool] = {}
        recs = []
        for f in top:
            if f.fix_guide not in seen:
                seen[f.fix_guide] = True
                recs.append(f"[{f.rule_id}] {f.fix_guide}")
            if len(recs) >= n:
                break
        return recs

    @staticmethod
    def rule_count() -> int:
        return len(RELIABILITY_RULES)
