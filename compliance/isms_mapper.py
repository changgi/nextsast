"""
compliance/isms_mapper.py — NextSAST v7.1 ISMS-P 자동 매핑 엔진
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
기능:
  - 스캔 결과 Finding → ISMS-P 통제항목 자동 매핑
  - 컴플라이언스 갭 분석 (Gap Analysis)
  - ISMS-P 준수율 점수 산정
  - KISA 보호나라 경보단계 반영
  - ISO 27001:2022 / NIST SSDF 교차 매핑

기획서 섹션 9 "컴플라이언스 & 감사" 구현
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Dict, Tuple


# ── ISMS-P 통제항목 정의 ─────────────────────────────────────────────────────

ISMS_P_CONTROLS: Dict[str, Dict] = {
    # ── 2.8 취약점 관리 ──────────────────────────────────────────────────────
    "2.8.1": {
        "title":       "보안 요구사항 정의",
        "category":    "2. 보호대책 요구사항",
        "domain":      "2.8 취약점 관리",
        "description": "정보시스템 개발·도입·운영 시 보안 요구사항 정의",
        "iso27001":    ["A.14.1.1", "A.14.2.1"],
        "nist_ssdf":   ["PO.1.1"],
        "severity_map": ["HIGH", "CRITICAL"],
        "rule_patterns": ["DESIGN", "ARCH", "INSECURE_DESIGN"],
    },
    "2.8.2": {
        "title":       "취약점 점검 및 조치",
        "category":    "2. 보호대책 요구사항",
        "domain":      "2.8 취약점 관리",
        "description": "정보시스템의 취약점을 정기적으로 점검하고 즉시 조치",
        "iso27001":    ["A.12.6.1"],
        "nist_ssdf":   ["RV.1.1", "RV.2.1", "RV.2.2"],
        "severity_map": ["CRITICAL", "HIGH", "MEDIUM"],
        "rule_patterns": ["CVE", "VULN", "INJECTION", "XSS", "SSRF", "RCE"],
    },
    "2.8.3": {
        "title":       "이력 관리",
        "category":    "2. 보호대책 요구사항",
        "domain":      "2.8 취약점 관리",
        "description": "취약점 발견·조치·이력을 체계적으로 관리",
        "iso27001":    ["A.12.6.1"],
        "nist_ssdf":   ["RV.2.2"],
        "severity_map": ["CRITICAL", "HIGH"],
        "rule_patterns": ["PATCH", "VEX", "HISTORY"],
    },
    # ── 2.9 소프트웨어 보안 ──────────────────────────────────────────────────
    "2.9.1": {
        "title":       "소프트웨어 개발 보안",
        "category":    "2. 보호대책 요구사항",
        "domain":      "2.9 소프트웨어 보안",
        "description": "소프트웨어 개발 시 보안 취약점이 발생하지 않도록 보안 코딩 적용",
        "iso27001":    ["A.14.2.1", "A.14.2.5"],
        "nist_ssdf":   ["PW.1.1", "PW.2.2", "PW.4.1"],
        "severity_map": ["CRITICAL", "HIGH", "MEDIUM"],
        "rule_patterns": [
            "INJECTION", "XSS", "CSRF", "SSRF", "PATH_TRAVERSAL",
            "DESERIALIZATION", "CRYPTO", "HARDCODED", "SQL",
        ],
    },
    "2.9.2": {
        "title":       "소프트웨어 취약점 관리",
        "category":    "2. 보호대책 요구사항",
        "domain":      "2.9 소프트웨어 보안",
        "description": "소프트웨어에 내재된 취약점을 식별하고 조치",
        "iso27001":    ["A.14.2.9"],
        "nist_ssdf":   ["PW.7.1", "RV.1.1"],
        "severity_map": ["CRITICAL", "HIGH"],
        "rule_patterns": ["SCA", "SUPPLY_CHAIN", "DEPENDENCY", "SBOM"],
    },
    # ── 2.5 접근통제 ─────────────────────────────────────────────────────────
    "2.5.1": {
        "title":       "사용자 계정 관리",
        "category":    "2. 보호대책 요구사항",
        "domain":      "2.5 접근통제",
        "description": "사용자 계정의 생성·변경·삭제를 체계적으로 관리",
        "iso27001":    ["A.9.2.1"],
        "nist_ssdf":   ["PO.5.1"],
        "severity_map": ["CRITICAL", "HIGH"],
        "rule_patterns": ["AUTH", "ACCOUNT", "PRIVILEGE", "BROKEN_AUTH"],
    },
    "2.5.4": {
        "title":       "접근권한 관리",
        "category":    "2. 보호대책 요구사항",
        "domain":      "2.5 접근통제",
        "description": "최소 권한 원칙에 따른 접근권한 부여 및 관리",
        "iso27001":    ["A.9.4.1"],
        "nist_ssdf":   ["PO.5.1"],
        "severity_map": ["CRITICAL", "HIGH"],
        "rule_patterns": ["PRIV_ESC", "IDOR", "AUTHZ", "ACCESS_CONTROL"],
    },
    # ── 2.6 암호화 ───────────────────────────────────────────────────────────
    "2.6.1": {
        "title":       "암호정책 적용",
        "category":    "2. 보호대책 요구사항",
        "domain":      "2.6 암호화",
        "description": "중요 정보의 저장·전송 시 안전한 암호화 알고리즘 적용",
        "iso27001":    ["A.10.1.1"],
        "nist_ssdf":   ["PW.6.1"],
        "severity_map": ["CRITICAL", "HIGH"],
        "rule_patterns": ["CRYPTO", "WEAK_CIPHER", "HARDCODED_KEY", "TLS", "SSL"],
    },
    # ── 2.11 이벤트 관리 ─────────────────────────────────────────────────────
    "2.11.1": {
        "title":       "로그 관리",
        "category":    "2. 보호대책 요구사항",
        "domain":      "2.11 이벤트 관리",
        "description": "정보시스템의 운영과 관련된 로그를 생성·보관",
        "iso27001":    ["A.12.4.1"],
        "nist_ssdf":   ["PW.8.1"],
        "severity_map": ["MEDIUM", "HIGH"],
        "rule_patterns": ["LOG", "AUDIT", "LOGGING"],
    },
    "2.11.2": {
        "title":       "이상행위 분석 및 모니터링",
        "category":    "2. 보호대책 요구사항",
        "domain":      "2.11 이벤트 관리",
        "description": "수집된 로그에서 이상행위를 탐지하고 모니터링",
        "iso27001":    ["A.12.4.3"],
        "nist_ssdf":   ["RV.1.3"],
        "severity_map": ["HIGH", "CRITICAL"],
        "rule_patterns": ["MONITOR", "ANOMALY", "KISA", "ALERT"],
    },
    # ── 2.12 사고 관리 ───────────────────────────────────────────────────────
    "2.12.1": {
        "title":       "보안 사고 대응",
        "category":    "2. 보호대책 요구사항",
        "domain":      "2.12 사고 관리",
        "description": "보안 사고 발생 시 신속한 대응 및 복구 절차 수립",
        "iso27001":    ["A.16.1.1"],
        "nist_ssdf":   ["RV.3.1"],
        "severity_map": ["CRITICAL"],
        "rule_patterns": ["INCIDENT", "KISA_EMERGENCY", "CVE_CRITICAL"],
    },
    # ── 2.14 공급망 ──────────────────────────────────────────────────────────
    "2.14.1": {
        "title":       "소프트웨어 공급망 보안",
        "category":    "2. 보호대책 요구사항",
        "domain":      "2.14 공급망 보안",
        "description": "외부 소프트웨어 및 오픈소스 컴포넌트의 보안 검증",
        "iso27001":    ["A.15.1.1"],
        "nist_ssdf":   ["PS.1.1", "PS.2.1", "PS.3.1"],
        "severity_map": ["CRITICAL", "HIGH"],
        "rule_patterns": ["SCA", "SBOM", "SUPPLY_CHAIN", "DEPENDENCY", "CVE"],
    },
}

# KISA 경보단계 → 준수율 패널티 (%)
ALERT_PENALTY: Dict[str, float] = {
    "정상":  0.0,
    "관심":  2.0,
    "주의":  5.0,
    "경계": 10.0,
    "심각": 15.0,
}


# ── 데이터 클래스 ────────────────────────────────────────────────────────────

@dataclass
class ControlStatus:
    """단일 ISMS-P 통제항목 준수 현황"""
    control_id:    str
    title:         str
    domain:        str
    status:        str                          # COMPLIANT / PARTIAL / NON_COMPLIANT / NA
    score:         float                        # 0~100
    findings:      List[Dict] = field(default_factory=list)
    evidence:      List[str]  = field(default_factory=list)
    iso27001:      List[str]  = field(default_factory=list)
    nist_ssdf:     List[str]  = field(default_factory=list)
    recommendation: str = ""


@dataclass
class ComplianceReport:
    """전체 ISMS-P 컴플라이언스 리포트"""
    scan_id:         str
    scanned_at:      str
    total_controls:  int
    compliant:       int
    partial:         int
    non_compliant:   int
    overall_score:   float                      # 0~100
    alert_level:     str                        # KISA 경보단계
    alert_penalty:   float
    controls:        List[ControlStatus] = field(default_factory=list)
    gap_items:       List[str]           = field(default_factory=list)
    priority_actions: List[str]          = field(default_factory=list)


# ── 매핑 엔진 ────────────────────────────────────────────────────────────────

class ISMSMapper:
    """
    SAST/SCA Finding → ISMS-P 통제항목 자동 매핑 엔진

    사용 예:
        mapper = ISMSMapper()
        report = mapper.analyze(findings, scan_id="NSAST5-...", alert_level="주의")
        print(mapper.format_summary(report))
    """

    def __init__(self):
        self._controls = ISMS_P_CONTROLS

    # ── 공개 API ─────────────────────────────────────────────────────────────

    def analyze(
        self,
        findings:    List[Dict],
        scan_id:     str  = "",
        alert_level: str  = "정상",
        sca_result:  Dict | None = None,
    ) -> ComplianceReport:
        """
        스캔 결과 전체를 분석하여 ISMS-P 컴플라이언스 리포트 생성

        Args:
            findings:    SAST 탐지 결과 목록
            scan_id:     스캔 ID (감사 증적용)
            alert_level: KISA 사이버위기 경보단계 (정상/관심/주의/경계/심각)
            sca_result:  SCA 스캔 결과 dict (선택)
        """
        # Finding을 통제항목별로 분류
        control_findings: Dict[str, List[Dict]] = {cid: [] for cid in self._controls}
        for finding in findings:
            cids = self._map_finding(finding)
            for cid in cids:
                control_findings[cid].append(finding)

        # SCA 결과 반영
        if sca_result:
            sca_cids = ["2.9.2", "2.14.1", "2.8.2"]
            sca_synthetic = self._synthesize_sca_findings(sca_result)
            for cid in sca_cids:
                control_findings[cid].extend(sca_synthetic)

        # 통제항목별 상태 계산
        statuses: List[ControlStatus] = []
        for cid, ctrl in self._controls.items():
            c_findings = control_findings.get(cid, [])
            status = self._calc_control_status(cid, ctrl, c_findings)
            statuses.append(status)

        # 전체 점수
        penalty  = ALERT_PENALTY.get(alert_level, 0.0)
        raw_score = (
            sum(s.score for s in statuses) / len(statuses)
            if statuses else 100.0
        )
        overall = max(0.0, raw_score - penalty)

        # 집계
        compliant     = sum(1 for s in statuses if s.status == "COMPLIANT")
        partial       = sum(1 for s in statuses if s.status == "PARTIAL")
        non_compliant = sum(1 for s in statuses if s.status == "NON_COMPLIANT")

        # 갭 분석
        gaps, priorities = self._gap_analysis(statuses, alert_level)

        return ComplianceReport(
            scan_id        = scan_id,
            scanned_at     = datetime.now(timezone.utc).isoformat(),
            total_controls = len(statuses),
            compliant      = compliant,
            partial        = partial,
            non_compliant  = non_compliant,
            overall_score  = round(overall, 1),
            alert_level    = alert_level,
            alert_penalty  = penalty,
            controls       = sorted(statuses, key=lambda s: s.score),
            gap_items      = gaps,
            priority_actions = priorities,
        )

    def map_finding_to_controls(self, finding: Dict) -> List[str]:
        """Finding 하나를 ISMS-P 통제항목 ID 목록으로 매핑 (외부용)"""
        return self._map_finding(finding)

    def format_summary(self, report: ComplianceReport) -> str:
        """콘솔 출력용 요약 텍스트 생성"""
        bar_full  = "█" * int(report.overall_score / 5)
        bar_empty = "░" * (20 - len(bar_full))
        lines = [
            "ISMS-P 준수 현황",
            "─" * 50,
            f"  전체 점수  : {report.overall_score:.1f}점  {bar_full}{bar_empty}",
            f"  경보 패널티: -{report.alert_penalty:.1f}점 ({report.alert_level})",
            f"  통제항목   : {report.total_controls}개",
            f"    준수      : {report.compliant}개",
            f"    부분      : {report.partial}개",
            f"    미준수    : {report.non_compliant}개",
            "",
        ]
        if report.gap_items:
            lines.append("  GAP 항목:")
            for g in report.gap_items[:5]:
                lines.append(f"    ✗ {g}")
        if report.priority_actions:
            lines.append("\n  우선 조치:")
            for i, a in enumerate(report.priority_actions[:3], 1):
                lines.append(f"    {i}. {a}")
        return "\n".join(lines)

    def to_dict(self, report: ComplianceReport) -> Dict:
        """JSON 직렬화용 dict"""
        return {
            "scan_id":       report.scan_id,
            "scanned_at":    report.scanned_at,
            "overall_score": report.overall_score,
            "alert_level":   report.alert_level,
            "alert_penalty": report.alert_penalty,
            "summary": {
                "total":         report.total_controls,
                "compliant":     report.compliant,
                "partial":       report.partial,
                "non_compliant": report.non_compliant,
            },
            "controls": [
                {
                    "id":             s.control_id,
                    "title":          s.title,
                    "domain":         s.domain,
                    "status":         s.status,
                    "score":          s.score,
                    "finding_count":  len(s.findings),
                    "iso27001":       s.iso27001,
                    "nist_ssdf":      s.nist_ssdf,
                    "recommendation": s.recommendation,
                    "evidence":       s.evidence,
                }
                for s in report.controls
            ],
            "gap_items":       report.gap_items,
            "priority_actions": report.priority_actions,
        }

    # ── 내부 헬퍼 ────────────────────────────────────────────────────────────

    def _map_finding(self, finding: Dict) -> List[str]:
        """Finding 속성을 기반으로 관련 ISMS-P 통제항목 결정"""
        rule_id  = (finding.get("rule_id")  or "").upper()
        category = (finding.get("category") or "").upper()
        owasp    = (finding.get("owasp")    or "").upper()
        cwe      = (finding.get("cwe")      or "").upper()
        severity = (finding.get("severity") or "LOW").upper()

        matched = set()

        for cid, ctrl in self._controls.items():
            patterns = ctrl.get("rule_patterns", [])
            sev_map  = ctrl.get("severity_map", [])

            if severity not in sev_map:
                continue

            for pat in patterns:
                if (pat in rule_id or pat in category or
                        pat in owasp   or pat in cwe):
                    matched.add(cid)
                    break

        # 심각도만으로 기본 매핑 (패턴 미매핑 시)
        if not matched:
            if severity == "CRITICAL":
                matched.add("2.8.2")
                matched.add("2.9.1")
            elif severity == "HIGH":
                matched.add("2.9.1")

        return list(matched)

    def _calc_control_status(
        self,
        cid:      str,
        ctrl:     Dict,
        findings: List[Dict],
    ) -> ControlStatus:
        """통제항목 하나의 준수 상태 및 점수 계산"""
        n = len(findings)
        n_crit = sum(1 for f in findings if f.get("severity") == "CRITICAL")
        n_high = sum(1 for f in findings if f.get("severity") == "HIGH")

        # 점수 산정: Finding 수·심각도 기반 차감
        score = 100.0
        score -= n_crit * 20.0
        score -= n_high * 10.0
        score -= (n - n_crit - n_high) * 3.0
        score = max(0.0, min(100.0, score))

        # 상태 결정
        if n == 0:
            status = "COMPLIANT"
        elif score >= 70:
            status = "PARTIAL"
        else:
            status = "NON_COMPLIANT"

        # 증거 목록 (Finding ID 목록)
        evidence = [
            f.get("rule_id", "?") + " L" + str(f.get("line", "?"))
            for f in findings[:5]
        ]

        # 권고 사항
        rec = self._make_recommendation(cid, n_crit, n_high, n)

        return ControlStatus(
            control_id     = cid,
            title          = ctrl["title"],
            domain         = ctrl["domain"],
            status         = status,
            score          = round(score, 1),
            findings       = findings,
            evidence       = evidence,
            iso27001       = ctrl.get("iso27001", []),
            nist_ssdf      = ctrl.get("nist_ssdf", []),
            recommendation = rec,
        )

    def _make_recommendation(
        self, cid: str, n_crit: int, n_high: int, total: int
    ) -> str:
        """통제항목별 맞춤 권고사항"""
        if total == 0:
            return "현재 위반 사항 없음. 정기 점검 주기 유지 권장."

        base_recs: Dict[str, str] = {
            "2.8.2": "CVE 취약점 즉시 패치. EPSS 상위 항목 48시간 내 조치.",
            "2.8.3": "VEX 상태 등록 및 패치 이력 관리 시스템 구축.",
            "2.9.1": "시큐어 코딩 가이드 적용. SAST 게이트 강화.",
            "2.9.2": "SBOM 생성 자동화. 오픈소스 라이선스 + CVE 주기적 검토.",
            "2.5.1": "최소 권한 원칙 적용. 계정 주기적 재검토.",
            "2.5.4": "RBAC 정책 재검토. IDOR·권한 상승 취약점 즉시 수정.",
            "2.6.1": "AES-256·RSA-2048 이상 알고리즘 사용. 하드코딩 비밀 제거.",
            "2.11.1": "로깅 전략 수립. 민감 데이터 마스킹 후 로그 저장.",
            "2.11.2": "KISA 보호나라 경보단계 모니터링 자동화 구축.",
            "2.12.1": "보안 사고 대응 절차(IRP) 수립 및 연 1회 이상 훈련.",
            "2.14.1": "SCA 자동화 파이프라인 구축. CycloneDX SBOM 배포 단계 의무화.",
        }
        base = base_recs.get(cid, "취약점 조치 및 보안 정책 강화.")

        if n_crit > 0:
            return f"[긴급] CRITICAL {n_crit}건 즉시 조치. " + base
        if n_high > 0:
            return f"[우선] HIGH {n_high}건 7일 내 조치. " + base
        return base

    def _gap_analysis(
        self,
        statuses:    List[ControlStatus],
        alert_level: str,
    ) -> Tuple[List[str], List[str]]:
        """갭 분석 및 우선 조치 목록 생성"""
        gaps:       List[str] = []
        priorities: List[str] = []

        non_comp = [s for s in statuses if s.status == "NON_COMPLIANT"]
        partial  = [s for s in statuses if s.status == "PARTIAL"]

        for s in sorted(non_comp, key=lambda x: x.score):
            gaps.append(
                f"{s.control_id} {s.title} "
                f"({len(s.findings)}건 위반, 점수 {s.score:.0f})"
            )
            if s.recommendation:
                priorities.append(f"[{s.control_id}] {s.recommendation}")

        for s in sorted(partial, key=lambda x: x.score)[:3]:
            gaps.append(
                f"{s.control_id} {s.title} "
                f"(부분 준수, 점수 {s.score:.0f})"
            )

        # 경보단계 연동 추가 조치
        alert_num = {"정상": 1, "관심": 2, "주의": 3, "경계": 4, "심각": 5}
        lv = alert_num.get(alert_level, 1)
        if lv >= 3:
            priorities.insert(0,
                f"[2.11.2] KISA '{alert_level}' 경보 → 모니터링 강화 및 비상 대응 체계 점검")
        if lv >= 4:
            priorities.insert(0,
                f"[2.12.1] KISA '{alert_level}' 경보 → 보안 사고 대응 절차(IRP) 즉시 발동")

        return gaps, priorities

    def _synthesize_sca_findings(self, sca_result: Dict) -> List[Dict]:
        """SCA 결과를 ISMS-P 매핑 가능한 Finding 형식으로 변환"""
        synthetic = []
        for f in sca_result.get("findings", []):
            severity = f.get("severity", "LOW")
            if severity not in ("CRITICAL", "HIGH"):
                continue
            synthetic.append({
                "rule_id":  f"SCA-{f.get('cve_id','UNKNOWN')}",
                "category": "SCA",
                "owasp":    "SUPPLY_CHAIN",
                "severity": severity,
                "line":     0,
                "message":  (
                    f"{f.get('package','')}@{f.get('version','')} "
                    f"{f.get('cve_id','')} CVSS={f.get('cvss',0)}"
                ),
            })
        return synthetic


# ─────────────────────────────────────────────────────────────────────────────
# ISMS-P 2023 전체 인증기준 (102개)
# 출처: 정보보호 및 개인정보보호 관리체계 인증기준 (2023년 개정)
# 관리체계 수립·운영(16개) + 보호대책 요구사항(64개) + 개인정보처리 단계별(22개)
# ─────────────────────────────────────────────────────────────────────────────
ISMS_P_2023_CONTROLS = {

    # ── 1. 관리체계 수립 및 운영 (16개) ──────────────────────────────────────
    "1.1.1": {"title":"경영진의 참여",           "category":"관리체계 수립·운영", "domain":"거버넌스"},
    "1.1.2": {"title":"최고책임자 지정",          "category":"관리체계 수립·운영", "domain":"거버넌스"},
    "1.1.3": {"title":"조직 구성",               "category":"관리체계 수립·운영", "domain":"거버넌스"},
    "1.1.4": {"title":"범위 설정",               "category":"관리체계 수립·운영", "domain":"범위"},
    "1.1.5": {"title":"정책 수립",               "category":"관리체계 수립·운영", "domain":"정책"},
    "1.1.6": {"title":"자원 할당",               "category":"관리체계 수립·운영", "domain":"거버넌스"},
    "1.2.1": {"title":"정보자산 식별",            "category":"관리체계 수립·운영", "domain":"자산관리"},
    "1.2.2": {"title":"현황 및 흐름분석",         "category":"관리체계 수립·운영", "domain":"자산관리"},
    "1.2.3": {"title":"위험 평가",               "category":"관리체계 수립·운영", "domain":"위험관리"},
    "1.2.4": {"title":"보호대책 선정",            "category":"관리체계 수립·운영", "domain":"위험관리"},
    "1.3.1": {"title":"보호대책 구현",            "category":"관리체계 수립·운영", "domain":"이행"},
    "1.3.2": {"title":"보호대책 공유",            "category":"관리체계 수립·운영", "domain":"이행"},
    "1.3.3": {"title":"운영현황 관리",            "category":"관리체계 수립·운영", "domain":"이행"},
    "1.4.1": {"title":"법적 요구사항 준수 검토",   "category":"관리체계 수립·운영", "domain":"법규준수"},
    "1.4.2": {"title":"관리체계 점검",            "category":"관리체계 수립·운영", "domain":"감사"},
    "1.4.3": {"title":"관리체계 개선",            "category":"관리체계 수립·운영", "domain":"개선"},

    # ── 2. 보호대책 요구사항 (64개) ───────────────────────────────────────────
    # 2.1 정책, 조직, 자산 관리
    "2.1.1": {"title":"정책의 유지관리",          "category":"보호대책", "domain":"정책"},
    "2.1.2": {"title":"조직의 유지관리",          "category":"보호대책", "domain":"조직"},
    "2.1.3": {"title":"정보자산 관리",            "category":"보호대책", "domain":"자산"},

    # 2.2 인적 보안
    "2.2.1": {"title":"주요 직무자 지정 및 관리", "category":"보호대책", "domain":"인적보안"},
    "2.2.2": {"title":"직무 분리",               "category":"보호대책", "domain":"인적보안"},
    "2.2.3": {"title":"보안 서약",               "category":"보호대책", "domain":"인적보안"},
    "2.2.4": {"title":"인식제고 및 교육훈련",      "category":"보호대책", "domain":"인적보안"},
    "2.2.5": {"title":"퇴직 및 직무변경 관리",    "category":"보호대책", "domain":"인적보안"},
    "2.2.6": {"title":"보안 위반 시 조치",        "category":"보호대책", "domain":"인적보안"},

    # 2.3 외부자 보안
    "2.3.1": {"title":"외부자 현황 관리",         "category":"보호대책", "domain":"외부자"},
    "2.3.2": {"title":"외부자 계약 시 보안",      "category":"보호대책", "domain":"외부자"},
    "2.3.3": {"title":"외부자 보안 이행 관리",    "category":"보호대책", "domain":"외부자"},
    "2.3.4": {"title":"외부자 계약 변경 및 종료", "category":"보호대책", "domain":"외부자"},

    # 2.4 물리 보안
    "2.4.1": {"title":"보호구역 지정",            "category":"보호대책", "domain":"물리보안"},
    "2.4.2": {"title":"출입통제",                "category":"보호대책", "domain":"물리보안"},
    "2.4.3": {"title":"정보시스템 보호",          "category":"보호대책", "domain":"물리보안"},
    "2.4.4": {"title":"보호설비 운영",            "category":"보호대책", "domain":"물리보안"},
    "2.4.5": {"title":"보호구역 내 작업",         "category":"보호대책", "domain":"물리보안"},
    "2.4.6": {"title":"반출입 기기 통제",         "category":"보호대책", "domain":"물리보안"},
    "2.4.7": {"title":"업무환경 보안",            "category":"보호대책", "domain":"물리보안"},

    # 2.5 인증 및 권한 관리
    "2.5.1": {"title":"사용자 계정 관리",         "category":"보호대책", "domain":"접근통제"},
    "2.5.2": {"title":"사용자 식별",             "category":"보호대책", "domain":"접근통제"},
    "2.5.3": {"title":"사용자 인증",             "category":"보호대책", "domain":"접근통제"},
    "2.5.4": {"title":"비밀번호 관리",           "category":"보호대책", "domain":"접근통제"},
    "2.5.5": {"title":"특수 계정 및 권한 관리",  "category":"보호대책", "domain":"접근통제"},
    "2.5.6": {"title":"접근권한 검토",           "category":"보호대책", "domain":"접근통제"},

    # 2.6 접근 통제
    "2.6.1": {"title":"네트워크 접근",           "category":"보호대책", "domain":"접근통제"},
    "2.6.2": {"title":"정보시스템 접근",         "category":"보호대책", "domain":"접근통제"},
    "2.6.3": {"title":"응용프로그램 접근",        "category":"보호대책", "domain":"접근통제"},
    "2.6.4": {"title":"데이터베이스 접근",        "category":"보호대책", "domain":"접근통제"},
    "2.6.5": {"title":"무선 네트워크 접근",       "category":"보호대책", "domain":"접근통제"},
    "2.6.6": {"title":"원격 접근 통제",          "category":"보호대책", "domain":"접근통제"},
    "2.6.7": {"title":"인터넷 접속 통제",        "category":"보호대책", "domain":"접근통제"},

    # 2.7 암호화 적용
    "2.7.1": {"title":"암호정책 적용",           "category":"보호대책", "domain":"암호화"},
    "2.7.2": {"title":"암호키 관리",             "category":"보호대책", "domain":"암호화"},

    # 2.8 정보시스템 도입 및 개발 보안
    "2.8.1": {"title":"보안 요구사항 정의",      "category":"보호대책", "domain":"개발보안"},
    "2.8.2": {"title":"보안 요구사항 검토 및 시험","category":"보호대책","domain":"개발보안"},
    "2.8.3": {"title":"시험과 운영환경 분리",    "category":"보호대책", "domain":"개발보안"},
    "2.8.4": {"title":"시험 데이터 보안",        "category":"보호대책", "domain":"개발보안"},
    "2.8.5": {"title":"소스 프로그램 관리",      "category":"보호대책", "domain":"개발보안"},
    "2.8.6": {"title":"운영환경 이관",           "category":"보호대책", "domain":"개발보안"},

    # 2.9 시스템 및 서비스 운영 관리
    "2.9.1": {"title":"변경관리",               "category":"보호대책", "domain":"운영"},
    "2.9.2": {"title":"성능 및 장애관리",        "category":"보호대책", "domain":"운영"},
    "2.9.3": {"title":"백업 및 복구 관리",       "category":"보호대책", "domain":"운영"},
    "2.9.4": {"title":"로그 및 접속 기록 관리",  "category":"보호대책", "domain":"감사로그"},
    "2.9.5": {"title":"시간 동기화",             "category":"보호대책", "domain":"운영"},
    "2.9.6": {"title":"보안시스템 운영",         "category":"보호대책", "domain":"운영"},
    "2.9.7": {"title":"공개 서버 보안",          "category":"보호대책", "domain":"운영"},

    # 2.10 시스템 및 서비스 보안 관리
    "2.10.1":{"title":"보안시스템 도입",         "category":"보호대책", "domain":"시스템보안"},
    "2.10.2":{"title":"클라우드 보안",           "category":"보호대책", "domain":"시스템보안"},
    "2.10.3":{"title":"공급망 보안",             "category":"보호대책", "domain":"시스템보안"},
    "2.10.4":{"title":"정보시스템의 보안 검토",  "category":"보호대책", "domain":"시스템보안"},
    "2.10.5":{"title":"취약점 점검 및 조치",     "category":"보호대책", "domain":"취약점관리"},
    "2.10.6":{"title":"패치관리",               "category":"보호대책", "domain":"취약점관리"},
    "2.10.7":{"title":"악성코드 통제",           "category":"보호대책", "domain":"악성코드"},

    # 2.11 사고 예방 및 대응
    "2.11.1":{"title":"사고 예방 및 대응 체계",  "category":"보호대책", "domain":"사고대응"},
    "2.11.2":{"title":"취약점 점검 및 모의훈련", "category":"보호대책", "domain":"사고대응"},
    "2.11.3":{"title":"이상 행위 분석 및 모니터링","category":"보호대책","domain":"모니터링"},
    "2.11.4":{"title":"사고 대응 및 복구",       "category":"보호대책", "domain":"사고대응"},

    # 2.12 재해복구
    "2.12.1":{"title":"재해, 재난 대비 안전조치","category":"보호대책", "domain":"BCP"},
    "2.12.2":{"title":"재해 복구 시험 및 개선",  "category":"보호대책", "domain":"BCP"},

    # ── 3. 개인정보 처리 단계별 요구사항 (22개) ──────────────────────────────
    # 3.1 개인정보 수집 시 보호조치
    "3.1.1": {"title":"개인정보 수집 제한",       "category":"개인정보처리", "domain":"수집"},
    "3.1.2": {"title":"개인정보의 수집 동의",      "category":"개인정보처리", "domain":"수집"},
    "3.1.3": {"title":"주민등록번호 처리 제한",    "category":"개인정보처리", "domain":"수집",
               "tags":["주민번호","SSN","RRN"]},
    "3.1.4": {"title":"민감 정보의 처리 제한",     "category":"개인정보처리", "domain":"수집"},
    "3.1.5": {"title":"간접 수집 보호조치",        "category":"개인정보처리", "domain":"수집"},
    "3.1.6": {"title":"영상정보처리기기 설치·운영", "category":"개인정보처리", "domain":"수집"},

    # 3.2 개인정보 보유 및 이용 시 보호조치
    "3.2.1": {"title":"개인정보 현황 관리",        "category":"개인정보처리", "domain":"보유·이용"},
    "3.2.2": {"title":"개인정보 품질 보장",        "category":"개인정보처리", "domain":"보유·이용"},
    "3.2.3": {"title":"개인정보 표시 제한 및 이용 시 보호조치","category":"개인정보처리","domain":"보유·이용"},
    "3.2.4": {"title":"이용자 단말기 접근 보호",    "category":"개인정보처리", "domain":"보유·이용"},
    "3.2.5": {"title":"개인정보 목적 외 이용 및 제공","category":"개인정보처리","domain":"보유·이용"},

    # 3.3 개인정보 제공 시 보호조치
    "3.3.1": {"title":"개인정보 제3자 제공",       "category":"개인정보처리", "domain":"제공"},
    "3.3.2": {"title":"업무 위탁 시 보호조치",     "category":"개인정보처리", "domain":"제공"},
    "3.3.3": {"title":"영업의 양수 등에 따른 개인정보의 이전","category":"개인정보처리","domain":"제공"},
    "3.3.4": {"title":"개인정보의 국외이전",        "category":"개인정보처리", "domain":"제공"},

    # 3.4 개인정보 파기 시 보호조치
    "3.4.1": {"title":"개인정보의 파기",           "category":"개인정보처리", "domain":"파기"},
    "3.4.2": {"title":"처리목적 달성 후 보유 시 조치","category":"개인정보처리","domain":"파기"},

    # 3.5 정보주체 권리 보호
    "3.5.1": {"title":"개인정보처리방침 공개",      "category":"개인정보처리", "domain":"권리보호"},
    "3.5.2": {"title":"정보주체 권리 보장",        "category":"개인정보처리", "domain":"권리보호"},
    "3.5.3": {"title":"이용내역 통보",             "category":"개인정보처리", "domain":"권리보호"},
    "3.5.4": {"title":"노출된 개인정보의 삭제·차단","category":"개인정보처리", "domain":"권리보호"},
    "3.5.5": {"title":"개인정보 유출 등에 대한 조치","category":"개인정보처리","domain":"권리보호",
               "deadline":"72시간 이내 신고"},
}

# 취약점 → ISMS-P 통제 매핑
VULN_TO_ISMS_MAP = {
    # 코드 취약점
    "SQLI":        ["2.6.4","2.8.1","2.8.2","2.10.5"],
    "XSS":         ["2.8.1","2.8.2","2.10.5"],
    "CMD_INJECT":  ["2.8.1","2.8.2","2.10.5","2.6.2"],
    "PATH_TRAV":   ["2.6.2","2.6.3","2.8.1"],
    "HARDCODE":    ["2.7.1","2.7.2","2.5.4"],
    "WEAK_CRYPTO": ["2.7.1","2.7.2"],
    "DESERIAL":    ["2.8.1","2.10.5"],
    "PII_KR":      ["3.1.3","3.1.4","2.7.1","3.2.3"],
    "PII":         ["3.1.1","3.1.2","3.2.1","3.2.3"],
    "SSRF":        ["2.6.1","2.6.7","2.8.1"],
    "OAUTH":       ["2.5.2","2.5.3","2.6.3"],
    "LDAP_INJECT": ["2.5.2","2.8.1","2.10.5"],
    "XXE":         ["2.8.1","2.8.2","2.10.5"],
    # 포렌식
    "BRUTE_FORCE": ["2.5.3","2.5.4","2.11.3"],
    "MALWARE":     ["2.10.7","2.11.1","2.11.4"],
    "ROOTKIT":     ["2.10.7","2.11.1","2.11.3"],
    "DATA_EXFIL":  ["2.11.3","2.11.4","3.5.5","2.6.1"],
    "PERSISTENCE": ["2.10.5","2.10.6","2.11.3"],
    # 인프라
    "WEAK_IAM":    ["2.5.1","2.5.5","2.5.6","2.6.2"],
    "WEAK_TLS":    ["2.7.1","2.7.2","2.6.1"],
    "OPEN_PORT":   ["2.6.1","2.9.6","2.10.4"],
    "CONTAINER":   ["2.10.2","2.10.4","2.10.5"],
    "CLOUD_MISC":  ["2.10.2","2.10.3"],
}


def get_isms_controls_for_finding(rule_id: str,
                                   severity: str = "MEDIUM") -> list:
    """취약점 규칙 ID → ISMS-P 2023 통제 항목 매핑"""
    rule_upper = rule_id.upper()
    for key, controls in VULN_TO_ISMS_MAP.items():
        if key in rule_upper:
            return [{"control_id": c,
                     "title": ISMS_P_2023_CONTROLS.get(c,{}).get("title",""),
                     "category": ISMS_P_2023_CONTROLS.get(c,{}).get("category",""),
                     "domain": ISMS_P_2023_CONTROLS.get(c,{}).get("domain","")}
                    for c in controls]
    # 기본 매핑
    return [{"control_id":"2.10.5","title":"취약점 점검 및 조치",
              "category":"보호대책","domain":"취약점관리"}]


def map_findings_to_isms(findings: list) -> dict:
    """발견 목록 전체 → ISMS-P 통제 매핑"""
    mapped = []
    control_hits = {}
    for f in findings:
        rule_id = f.get("rule_id","")
        controls = get_isms_controls_for_finding(rule_id, f.get("severity","MEDIUM"))
        mapped.append({**f, "isms_controls": controls})
        for c in controls:
            cid = c["control_id"]
            control_hits[cid] = control_hits.get(cid, 0) + 1

    # 미충족 통제 분석
    gap = [{"control_id":cid,"count":cnt,
            "title":ISMS_P_2023_CONTROLS.get(cid,{}).get("title",""),
            "category":ISMS_P_2023_CONTROLS.get(cid,{}).get("category","")}
           for cid, cnt in sorted(control_hits.items(), key=lambda x:-x[1])]

    return {
        "total_findings":    len(findings),
        "controls_impacted": len(control_hits),
        "total_controls":    len(ISMS_P_2023_CONTROLS),
        "coverage_pct":      round(len(control_hits)/len(ISMS_P_2023_CONTROLS)*100, 1),
        "mapped":            mapped,
        "gap_analysis":      gap[:20],
    }
