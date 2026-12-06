"""
agent_ext/agent14_forensic_guard.py
NextSAST v7.1 — Agent-14: Forensic Guard (포렌식 통합 에이전트)

역할:
  - OS 로그·브라우저·솔루션 로그 실시간 수집·분석
  - MITRE ATT&CK 자동 매핑 및 공격 시나리오 추론
  - 브루트포스·데이터유출·래터럴무브먼트 탐지
  - 포렌식 타임라인 생성 및 보고서 통합
  - 증분 수집 스케줄러 제어
"""
from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class Agent14ForensicGuard:
    """
    AI 에이전트 14 — Forensic Guard

    포렌식 수집·분석 전담 에이전트
    다른 에이전트(A1~A13)의 발견과 포렌식 결과를 교차 검증
    """

    AGENT_ID   = "agent-14"
    AGENT_NAME = "Forensic Guard"
    VERSION    = "7.1"

    # 포렌식 탐지 → 코드 취약점 상관관계 규칙
    CORRELATION_RULES = [
        {
            "forensic_pattern": "sql_injection",
            "code_pattern":     ["ULTRA-SQLI", "ULTRA-GOV-002"],
            "boost_severity":   True,
            "description":      "웹 로그 SQLi 공격 + 코드 SQLi 취약점 동시 탐지 → CRITICAL 상향",
        },
        {
            "forensic_pattern": "brute_force_ssh",
            "code_pattern":     ["ULTRA-AUTH", "ULTRA-KR-005"],
            "boost_severity":   True,
            "description":      "SSH 브루트포스 + 하드코딩 자격증명 → 즉각 조치 필요",
        },
        {
            "forensic_pattern": "data_exfiltration",
            "code_pattern":     ["ULTRA-PII-KR", "ULTRA-SSRF"],
            "boost_severity":   True,
            "description":      "데이터 유출 시도 + PII 미암호화 → 개인정보보호법 위반 위험",
        },
        {
            "forensic_pattern": "docker_privilege",
            "code_pattern":     ["ULTRA-CLOUD-002", "ULTRA-CLOUD-003"],
            "boost_severity":   True,
            "description":      "Docker 권한 남용 + K8s 설정 오류 → 컨테이너 탈출 위험",
        },
        {
            "forensic_pattern": "log4shell",
            "code_pattern":     ["ULTRA-0DAY-001"],
            "boost_severity":   True,
            "description":      "Log4Shell 공격 시도 + 취약 코드 동시 탐지 → 즉각 패치 필요",
        },
    ]

    def __init__(self, forensic_base_dir: str = "./forensic_data"):
        self.forensic_dir = Path(forensic_base_dir)
        self._scheduler   = None
        self._running     = False

    # ── 메인 실행 ──────────────────────────────────────────────────────────────
    def run(self, findings: List[Dict] = None,
            scan_path: str = None,
            options: Dict = None) -> Dict:
        """
        에이전트 14 실행

        Args:
            findings: 다른 에이전트의 코드 스캔 결과
            scan_path: 스캔 대상 경로
            options: 옵션 (incremental, collectors, hours 등)
        """
        options  = options or {}
        findings = findings or []
        start    = time.time()

        print(f"  [{self.AGENT_ID}] {self.AGENT_NAME} 시작...")

        result = {
            "agent":         self.AGENT_ID,
            "agent_name":    self.AGENT_NAME,
            "agent_findings": [],
            "forensic_summary": {},
            "timeline_events":  0,
            "attack_scenarios": [],
            "correlations":     [],
            "risk_boost":       [],
            "elapsed_sec":      0,
        }

        try:
            # 1. 포렌식 수집
            forensic_result = self._collect_forensic(options)
            result["forensic_summary"] = forensic_result.get("summary", {})

            # 2. 타임라인 분석 + MITRE ATT&CK
            timeline_result = self._analyze_timeline(options)
            result["timeline_events"]  = timeline_result.get("total_events", 0)
            result["attack_scenarios"] = timeline_result.get("attack_scenarios", [])

            # 3. 고급 패턴 분석
            advanced = self._run_advanced_analysis()
            result["agent_findings"].extend(
                self._convert_to_findings(advanced)
            )

            # 4. 코드 스캔 결과와 교차 검증
            if findings:
                correlations = self._correlate_with_code(
                    findings, forensic_result, timeline_result)
                result["correlations"] = correlations
                # 심각도 상향된 발견 추가
                for corr in correlations:
                    if corr.get("boost_severity"):
                        result["risk_boost"].append(corr)
                        result["agent_findings"].append({
                            "rule_id":   f"FORENS-CORR-{corr['rule'][:10].upper()}",
                            "severity":  "CRITICAL",
                            "category":  "ForensicCorrelation",
                            "message":   corr["description"],
                            "filepath":  scan_path or "",
                            "source_tool": "agent-14-forensic",
                            "isms_p_control": "2.11.1",
                            "law_refs":  ["개인정보보호법 제29조"],
                        })

            # 5. 통합 HTML 보고서 생성
            report_path = str(self.forensic_dir / "output" / "forensic_report.html")
            try:
                from forensic.reporters import ForensicHTMLReporter
                reporter = ForensicHTMLReporter(base_dir=str(self.forensic_dir))
                reporter.generate(report_path)
                result["report_path"] = report_path
            except Exception as e:
                logger.debug("보고서 생성 오류: %s", e)

        except Exception as e:
            logger.error("[agent-14] 실행 오류: %s", e)
            result["error"] = str(e)

        result["elapsed_sec"] = round(time.time() - start, 3)
        logger.info("[agent-14] 완료: findings=%d, timeline=%d, scenarios=%d (%.1fs)",
                    len(result["agent_findings"]),
                    result["timeline_events"],
                    len(result["attack_scenarios"]),
                    result["elapsed_sec"])
        return result

    # ── 포렌식 수집 ────────────────────────────────────────────────────────────
    def _collect_forensic(self, options: Dict) -> Dict:
        """포렌식 수집 실행"""
        try:
            from forensic import ForensicEngine
            eng = ForensicEngine(base_dir=str(self.forensic_dir))
            collectors = options.get("collectors", ["os", "solution"])
            incremental = options.get("incremental", True)
            return eng.collect_all(incremental=incremental,
                                   collectors=collectors)
        except Exception as e:
            logger.debug("포렌식 수집 오류: %s", e)
            return {}

    # ── 타임라인 분석 ──────────────────────────────────────────────────────────
    def _analyze_timeline(self, options: Dict) -> Dict:
        """타임라인 분석"""
        try:
            from forensic.analyzers import TimelineAnalyzer
            hours = options.get("hours", 72)
            analyzer = TimelineAnalyzer(base_dir=str(self.forensic_dir))
            events   = analyzer.build_timeline(hours=hours, min_severity="HIGH")
            scenarios = analyzer.analyze_attack_scenario(events)
            return {
                "total_events":    len(events),
                "attack_scenarios": scenarios,
                "mitre_coverage":  list({e.mitre_tactic for e in events
                                         if e.mitre_tactic}),
            }
        except Exception as e:
            logger.debug("타임라인 분석 오류: %s", e)
            return {}

    # ── 고급 분석 ──────────────────────────────────────────────────────────────
    def _run_advanced_analysis(self) -> Dict:
        """고급 패턴 분석"""
        try:
            from forensic.analyzers import LogPatternAnalyzer
            a = LogPatternAnalyzer(base_dir=str(self.forensic_dir))
            return a.run_full_analysis()
        except Exception as e:
            logger.debug("고급 분석 오류: %s", e)
            return {}

    def _convert_to_findings(self, advanced: Dict) -> List[Dict]:
        """고급 분석 결과를 표준 Finding 형식으로 변환"""
        findings = []

        for bf in advanced.get("brute_force", [])[:10]:
            findings.append({
                "rule_id":       "FORENS-BRUTE-001",
                "severity":      bf["severity"],
                "category":      "ForensicBruteForce",
                "message":       bf["description"],
                "source_tool":   "agent-14-forensic",
                "isms_p_control": "2.7.1",
                "law_refs":      ["정보통신망법 제48조"],
                "ip":            bf.get("ip",""),
                "attempts":      bf.get("attempts", 0),
                "is_tor":        bf.get("is_tor", False),
            })

        for st in advanced.get("scan_tools", [])[:5]:
            findings.append({
                "rule_id":       "FORENS-SCAN-001",
                "severity":      "HIGH",
                "category":      "ForensicScanTool",
                "message":       st.get("description", ""),
                "source_tool":   "agent-14-forensic",
                "isms_p_control": "2.11.2",
                "law_refs":      ["정보통신기반보호법 제12조"],
            })

        for ex in advanced.get("exfiltration", [])[:5]:
            findings.append({
                "rule_id":       "FORENS-EXFIL-001",
                "severity":      ex["severity"],
                "category":      "ForensicExfiltration",
                "message":       ex.get("description", ""),
                "source_tool":   "agent-14-forensic",
                "isms_p_control": "2.9.1",
                "law_refs":      ["개인정보보호법 제29조"],
            })

        for lm in advanced.get("lateral_movement", [])[:5]:
            findings.append({
                "rule_id":       "FORENS-LATERAL-001",
                "severity":      lm["severity"],
                "category":      "ForensicLateralMovement",
                "message":       lm.get("description", ""),
                "source_tool":   "agent-14-forensic",
                "isms_p_control": "2.6.1",
                "law_refs":      [],
            })

        return findings

    # ── 코드 결과와 교차 검증 ──────────────────────────────────────────────────
    def _correlate_with_code(self, code_findings: List[Dict],
                              forensic_result: Dict,
                              timeline_result: Dict) -> List[Dict]:
        """코드 스캔 결과와 포렌식 결과 교차 검증"""
        correlations = []

        code_rule_ids = {f.get("rule_id","") for f in code_findings}
        mitre_coverage = set(timeline_result.get("mitre_coverage", []))
        scenarios = timeline_result.get("attack_scenarios", [])

        for rule in self.CORRELATION_RULES:
            # 코드 취약점 있는지 확인
            code_match = any(
                any(pat in rid for rid in code_rule_ids)
                for pat in rule["code_pattern"]
            )

            # 포렌식 패턴 있는지 확인
            forensic_match = self._check_forensic_pattern(
                rule["forensic_pattern"], forensic_result, timeline_result)

            if code_match and forensic_match:
                correlations.append({
                    "rule":            rule["forensic_pattern"],
                    "description":     rule["description"],
                    "boost_severity":  rule["boost_severity"],
                    "code_patterns":   rule["code_pattern"],
                    "forensic_evidence": True,
                })

        # 공격 시나리오가 있고 CRITICAL 코드 취약점이 있으면 추가 경보
        critical_code = [f for f in code_findings
                         if f.get("severity") == "CRITICAL"]
        critical_scenarios = [s for s in scenarios
                               if s.get("risk") == "CRITICAL"]
        if critical_code and critical_scenarios:
            correlations.append({
                "rule":           "combined_attack",
                "description":    (f"CRITICAL 코드 취약점 {len(critical_code)}건 + "
                                   f"CRITICAL 공격 시나리오 {len(critical_scenarios)}개 동시 탐지 "
                                   "— 즉각 침해대응 필요"),
                "boost_severity": True,
                "code_count":     len(critical_code),
                "scenario_count": len(critical_scenarios),
            })

        return correlations

    def _check_forensic_pattern(self, pattern: str,
                                 forensic_result: Dict,
                                 timeline_result: Dict) -> bool:
        """포렌식 결과에서 특정 패턴 존재 여부 확인"""
        summary = forensic_result.get("summary", {})
        mitre   = set(timeline_result.get("mitre_coverage", []))
        scenarios = {s.get("scenario","") for s in
                     timeline_result.get("attack_scenarios", [])}

        checks = {
            "sql_injection":    ("Injection" in " ".join(mitre) or
                                 "Initial Access" in mitre),
            "brute_force_ssh":  "Credential Access" in mitre,
            "data_exfiltration": "Exfiltration" in mitre,
            "docker_privilege": (summary.get("solution_findings", 0) > 0),
            "log4shell":        ("Initial Access" in mitre and
                                 "Execution" in mitre),
        }
        return checks.get(pattern, False)

    # ── 스케줄러 제어 ──────────────────────────────────────────────────────────
    def start_scheduler(self, intervals: Dict = None) -> None:
        """포렌식 수집 스케줄러 시작"""
        try:
            from forensic.collectors.incremental_scheduler import ForensicScheduler
            self._scheduler = ForensicScheduler(
                base_dir=str(self.forensic_dir),
                intervals=intervals or {1:60, 2:300, 3:900, 4:3600}
            )
            self._scheduler.start(daemon=True)
            logger.info("[agent-14] 포렌식 스케줄러 시작")
        except Exception as e:
            logger.error("[agent-14] 스케줄러 시작 실패: %s", e)

    def stop_scheduler(self) -> None:
        if self._scheduler:
            self._scheduler.stop()

    def get_scheduler_stats(self) -> Dict:
        if self._scheduler:
            return self._scheduler.stats()
        return {}
