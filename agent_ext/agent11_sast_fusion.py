"""
agent_ext/agent11_sast_fusion.py — NextSAST v7.1 Agent-11: Multi-SAST Fusion Engine

기사 출처 SAST 도구 전체 통합:
  - Bandit    (Python AST 기반, bestmagazine)
  - Semgrep   (멀티언어 패턴 기반, bestmagazine)
  - Safety    (Python 의존성 CVE, bestmagazine)
  + NextSAST  자체 L1/L2 하이브리드 엔진 (기존 v7.1)

결과 병합 → 중복 제거 → 신뢰도 부스트 → ISMS-P 자동 매핑
"""
from __future__ import annotations
import logging
import os
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# 복수 도구가 동일 이슈 탐지 시 → 심각도 업그레이드 테이블
_BOOST_RULES = {
    ("bandit", "semgrep"): {"MEDIUM": "HIGH", "LOW": "MEDIUM"},
    ("bandit", "nextsast"): {"LOW": "MEDIUM"},
    ("semgrep", "nextsast"): {"MEDIUM": "HIGH"},
    ("bandit", "semgrep", "nextsast"): {"MEDIUM": "CRITICAL", "HIGH": "CRITICAL"},
}


class SASTFusionEngine:
    """
    Agent-11: 멀티 SAST 결과 융합 엔진

    파이프라인:
      1. Bandit   스캔
      2. Semgrep  스캔
      3. Safety   스캔 (의존성)
      4. NextSAST 내부 엔진
      5. 결과 병합 + 중복 탐지 + 신뢰도 부스트
      6. ISMS-P 통제 매핑 + OWASP 매핑
    """

    def __init__(self,
                 enable_bandit: bool = True,
                 enable_semgrep: bool = True,
                 enable_safety: bool = True,
                 enable_nextsast: bool = True,
                 timeout: int = 300,
                 semgrep_rulesets: Optional[List[str]] = None):
        self.enable_bandit   = enable_bandit
        self.enable_semgrep  = enable_semgrep
        self.enable_safety   = enable_safety
        self.enable_nextsast = enable_nextsast
        self.timeout         = timeout
        self.semgrep_rulesets = semgrep_rulesets  # None이면 자동 선택
        self._tool_results: Dict[str, List[Dict]] = {}

    # ── 전체 스캔 실행 ─────────────────────────────────────────────────────────
    def scan(self, path: str, lang: str = "python") -> Dict:
        """
        path를 모든 SAST 도구로 스캔 후 융합 결과 반환

        Returns:
            {
              "path": str,
              "findings": List[Dict],     # 병합·중복제거·부스팅된 결과
              "by_tool": Dict[str, List], # 도구별 원본 결과
              "duplicate_groups": int,    # 중복 탐지 그룹 수
              "boosted": int,             # 심각도 업그레이드된 발견 수
              "summary": Dict,
              "agent": "Agent-11-SAST-Fusion"
            }
        """
        if not os.path.exists(path):
            return {"error": f"경로 없음: {path}"}

        all_raw: List[Dict] = []

        # ── 1. Bandit ─────────────────────────────────────────────────────────
        if self.enable_bandit:
            bandit_findings = self._run_bandit(path)
            self._tool_results["bandit"] = bandit_findings
            all_raw.extend(bandit_findings)
            logger.info("Bandit: %d개 발견", len(bandit_findings))

        # ── 2. Semgrep ────────────────────────────────────────────────────────
        if self.enable_semgrep:
            semgrep_findings = self._run_semgrep(path, lang)
            self._tool_results["semgrep"] = semgrep_findings
            all_raw.extend(semgrep_findings)
            logger.info("Semgrep: %d개 발견", len(semgrep_findings))

        # ── 3. Safety (의존성 CVE) ────────────────────────────────────────────
        if self.enable_safety:
            safety_findings = self._run_safety(path)
            self._tool_results["safety"] = safety_findings
            all_raw.extend(safety_findings)
            logger.info("Safety: %d개 발견", len(safety_findings))

        # ── 4. NextSAST 내부 L1/L2 ───────────────────────────────────────────
        if self.enable_nextsast:
            ns_findings = self._run_nextsast(path, lang)
            self._tool_results["nextsast"] = ns_findings
            all_raw.extend(ns_findings)
            logger.info("NextSAST: %d개 발견", len(ns_findings))

        # ── 5. 중복 탐지 + 신뢰도 부스팅 ─────────────────────────────────────
        merged, dup_groups, boosted = self._fuse(all_raw)

        # ── 6. 정렬 ───────────────────────────────────────────────────────────
        merged.sort(key=lambda x: _SEV_ORDER.get(x.get("severity", "INFO"), 4))

        return {
            "path":             path,
            "findings":         merged,
            "by_tool":          {k: v for k, v in self._tool_results.items()},
            "duplicate_groups": dup_groups,
            "boosted":          boosted,
            "summary":          self._make_summary(merged),
            "agent":            "Agent-11-SAST-Fusion",
        }

    # ── 개별 도구 실행 ─────────────────────────────────────────────────────────
    def _run_bandit(self, path: str) -> List[Dict]:
        try:
            from sast_external.bandit_adapter import BanditAdapter
            adapter = BanditAdapter(timeout=self.timeout)
            return adapter.scan(path, recursive=True)
        except Exception as e:
            logger.warning("Bandit 실행 실패: %s", e)
            return []

    def _run_semgrep(self, path: str, lang: str) -> List[Dict]:
        try:
            from sast_external.semgrep_adapter import SemgrepAdapter
            adapter = SemgrepAdapter(timeout=self.timeout)
            return adapter.scan(path, rulesets=self.semgrep_rulesets, lang=lang)
        except Exception as e:
            logger.warning("Semgrep 실행 실패: %s", e)
            return []

    def _run_safety(self, path: str) -> List[Dict]:
        try:
            from sast_external.safety_adapter import SafetyAdapter
            adapter = SafetyAdapter(timeout=self.timeout)
            return adapter.scan_path(path)
        except Exception as e:
            logger.warning("Safety 실행 실패: %s", e)
            return []

    def _run_nextsast(self, path: str, lang: str) -> List[Dict]:
        try:
            from scanner.hybrid_runner import HybridRunner
            runner = HybridRunner()
            results = runner.scan_path(path)
            # NextSAST finding → 표준 포맷
            normalized = []
            for f in results:
                f.setdefault("tool", "nextsast")
                f.setdefault("source_tool", "nextsast")
                normalized.append(f)
            return normalized
        except Exception as e:
            logger.warning("NextSAST 내부 스캔 실패: %s", e)
            return []

    # ── 융합 엔진 ──────────────────────────────────────────────────────────────
    def _fuse(self, findings: List[Dict]) -> Tuple[List[Dict], int, int]:
        """
        중복 탐지 그룹화 → 신뢰도 부스팅 → 단일 finding으로 병합
        Returns: (merged_list, dup_group_count, boosted_count)
        """
        # 1단계: 위치 기반 그룹화 (filepath + line 유사)
        groups: Dict[str, List[Dict]] = {}
        for f in findings:
            key = self._location_key(f)
            groups.setdefault(key, []).append(f)

        merged = []
        dup_groups = 0
        boosted = 0

        for key, group in groups.items():
            if len(group) == 1:
                f = group[0]
                f["confirmed_by"] = [f.get("tool", "unknown")]
                merged.append(f)
            else:
                dup_groups += 1
                # 가장 높은 심각도 선택
                group.sort(key=lambda x: _SEV_ORDER.get(x.get("severity","INFO"),4))
                best = dict(group[0])
                tools = list({f.get("tool","unknown") for f in group})
                best["confirmed_by"] = tools
                best["confirmation_count"] = len(group)
                # 신뢰도 부스팅
                orig_sev = best.get("severity", "LOW")
                boosted_sev = self._boost_severity(orig_sev, tools)
                if _SEV_ORDER.get(boosted_sev, 4) < _SEV_ORDER.get(orig_sev, 4):
                    best["severity"] = boosted_sev
                    best["severity_boosted"] = True
                    best["original_severity"] = orig_sev
                    boosted += 1
                # 모든 도구 메시지 병합
                best["all_messages"] = [
                    {"tool": f.get("tool","?"), "msg": f.get("message","")}
                    for f in group
                ]
                merged.append(best)

        return merged, dup_groups, boosted

    def _location_key(self, f: Dict) -> str:
        """파일 + 라인 유사 그룹화 키 (라인 ±3 허용)"""
        fp = f.get("filepath", "")
        line = f.get("line", 0)
        bucket = (line // 5) * 5  # 5줄 단위 버킷
        # CWE 유형도 포함하여 동일 유형 이슈만 그룹화
        cwes = ",".join(sorted(f.get("cwe_ids", [])))
        return f"{fp}:{bucket}:{cwes}"

    def _boost_severity(self, current: str, tools: List[str]) -> str:
        """복수 도구 동시 탐지 시 심각도 업그레이드 (더 긴 키 우선)"""
        tool_set = set(tools)
        best_match = None
        best_len   = 0
        for rule_key, upgrade_map in _BOOST_RULES.items():
            if all(t in tool_set for t in rule_key):
                if len(rule_key) > best_len:
                    best_match = upgrade_map
                    best_len   = len(rule_key)
        if best_match:
            return best_match.get(current, current)
        return current

    # ── 통계 ──────────────────────────────────────────────────────────────────
    def _make_summary(self, findings: List[Dict]) -> Dict:
        by_sev: Dict[str, int] = {}
        by_tool: Dict[str, int] = {}
        by_cwe: Dict[str, int] = {}
        confirmed_multi = 0

        for f in findings:
            s = f.get("severity", "INFO")
            by_sev[s] = by_sev.get(s, 0) + 1
            for t in f.get("confirmed_by", [f.get("tool", "?")]):
                by_tool[t] = by_tool.get(t, 0) + 1
            for c in f.get("cwe_ids", []):
                by_cwe[c] = by_cwe.get(c, 0) + 1
            if len(f.get("confirmed_by", [])) > 1:
                confirmed_multi += 1

        return {
            "total":              len(findings),
            "by_severity":        by_sev,
            "by_tool":            by_tool,
            "top_cwe":            sorted(by_cwe.items(), key=lambda x: -x[1])[:10],
            "multi_confirmed":    confirmed_multi,
            "critical":           by_sev.get("CRITICAL", 0),
            "high":               by_sev.get("HIGH", 0),
        }

    # ── 보고서 출력 ────────────────────────────────────────────────────────────
    def format_report(self, result: Dict) -> str:
        lines = [
            "=" * 70,
            "[Agent-11] Multi-SAST Fusion 스캔 결과",
            f"경로: {result.get('path','?')}",
            "=" * 70,
        ]
        summary = result.get("summary", {})
        lines.append(
            f"총 발견: {summary.get('total',0)}개  "
            f"(CRITICAL:{summary.get('critical',0)} HIGH:{summary.get('high',0)})"
        )
        lines.append(
            f"중복 탐지 그룹: {result.get('duplicate_groups',0)}개  "
            f"심각도 업그레이드: {result.get('boosted',0)}개"
        )
        lines.append("\n[도구별 결과]")
        for tool, cnt in summary.get("by_tool", {}).items():
            lines.append(f"  {tool:15s}: {cnt}개")
        lines.append("\n[Top CWE]")
        for cwe, cnt in summary.get("top_cwe", []):
            lines.append(f"  {cwe:12s}: {cnt}개")
        lines.append("\n[HIGH+ 발견 (상위 20개)]")
        for f in result.get("findings", []):
            if _SEV_ORDER.get(f.get("severity","INFO"), 4) > 1:
                break
            tools_str = "+".join(f.get("confirmed_by", ["?"]))
            lines.append(
                f"  [{f.get('severity'):8s}] [{tools_str:20s}] "
                f"{f.get('filepath','')}:{f.get('line',0)} "
                f"— {f.get('message','')[:60]}"
            )
        lines.append("=" * 70)
        return "\n".join(lines)
