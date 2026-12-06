"""forensic/forensic_engine.py — NextSAST v7.1 통합 포렌식 엔진"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class ForensicEngine:
    """
    NextSAST v7.1 통합 포렌식 엔진

    OS 로그·캐시 + 브라우저 + 보안솔루션·프로그램 로그
    증분 수집 (마지막 수집 이후 변경 파일만)
    """

    def __init__(self, base_dir: str = "./forensic_data"):
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)

        from forensic.collectors.os_log_collector import OSLogCollector
        from forensic.collectors.browser_collector import BrowserCollector
        from forensic.collectors.solution_log_collector import SolutionLogCollector
        try:
            from forensic.collectors.virustotal_scanner import VirusTotalScanner as _VT
            self.vt = _VT(db_path=str(self.base_dir / "vt_cache.db"))
        except Exception:
            self.vt = None
        try:
            from forensic.collectors.userdata_collector import UserdataCollector as _UC
            self.userdata = _UC(
                db_path    = str(self.base_dir / "forensic_userdata.db"),
                output_dir = str(self.base_dir / "output" / "userdata"),
            )
        except Exception:
            self.userdata = None

        self.os_collector = OSLogCollector(
            db_path=str(self.base_dir / "forensic_os.db"),
            output_dir=str(self.base_dir / "output"),
        )
        self.browser = BrowserCollector(
            db_path=str(self.base_dir / "forensic_browser.db"),
            output_dir=str(self.base_dir / "output"),
        )
        self.solution = SolutionLogCollector(
            db_path=str(self.base_dir / "forensic_solution.db"),
            output_dir=str(self.base_dir / "output"),
        )
        self._scheduler = None

    def collect_all(self, incremental: bool = True,
                    collectors: List[str] = None) -> Dict:
        """
        전체 포렌식 수집

        Args:
            incremental: True면 마지막 수집 이후 변경분만
            collectors: ["os","browser","solution"] 중 선택 (None=전체)
        """
        target = collectors or ["os", "browser", "solution"]
        results = {}
        total_findings = 0

        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        print(f"\n{'='*65}")
        print(f"  NextSAST v7.1 포렌식 수집 시작")
        print(f"  세션: FORENSIC-{ts}")
        print(f"  모드: {'증분' if incremental else '전체'}")
        print(f"  대상: {', '.join(target)}")
        print(f"{'='*65}\n")

        if "os" in target:
            print("🖥️  [1/3] OS 로그·캐시 수집...")
            results["os"] = self.os_collector.collect_all(incremental)
            total_findings += results["os"].get("findings", 0)

        if "browser" in target:
            print("\n🌐 [2/3] 브라우저 DB·로그·캐시 수집...")
            results["browser"] = self.browser.collect_all(incremental)
            total_findings += results["browser"].get("total_suspicious", 0)

        if "solution" in target:
            print("\n🛡️  [3/3] 보안솔루션·프로그램 로그 수집...")
            results["solution"] = self.solution.collect_all(incremental)
            total_findings += results["solution"].get("total_findings", 0)

        summary = self._build_summary(results, total_findings)

        print(f"\n{'='*65}")
        print(f"  수집 완료!  총 발견: {total_findings}건")
        print(f"  CRITICAL: {summary.get('critical',0)}건  HIGH: {summary.get('high',0)}건")
        print(f"{'='*65}\n")

        return {
            "session_id":   f"FORENSIC-{ts}",
            "incremental":  incremental,
            "summary":      summary,
            "results":      results,
            "collected_at": datetime.now(timezone.utc).isoformat(),
        }

    def _build_summary(self, results: Dict, total_findings: int) -> Dict:
        os_stats  = self.os_collector.stats()
        br_stats  = self.browser.stats()
        sol_stats = self.solution.stats()
        return {
            "total_findings":     total_findings,
            "critical":           sol_stats.get("critical", 0),
            "high":               sol_stats.get("high", 0),
            "os_items":           os_stats.get("total_items", 0),
            "browser_history":    br_stats.get("history_total", 0),
            "browser_suspicious": br_stats.get("history_suspicious", 0),
            "solution_findings":  sol_stats.get("total_findings", 0),
            "sensitive_cookies":  br_stats.get("cookies_sensitive", 0),
        }

    def get_all_critical(self, hours: int = 24) -> Dict:
        """모든 수집기에서 CRITICAL/HIGH 발견 통합 반환"""
        return {
            "os_findings":        self.os_collector.get_findings("CRITICAL", hours),
            "browser_suspicious": self.browser.get_suspicious_history("HIGH", hours * 30),
            "solution_critical":  self.solution.get_critical_findings(hours),
            "sensitive_cookies":  self.browser.get_sensitive_cookies(),
        }



    def get_timeline(self, hours: int = 72,
                     output_path: str = None) -> dict:
        """타임라인 분석 + HTML 생성"""
        from forensic.analyzers import TimelineAnalyzer
        analyzer = TimelineAnalyzer(base_dir=str(self.base_dir))
        events    = analyzer.build_timeline(hours=hours)
        scenarios = analyzer.analyze_attack_scenario(events)
        result = {
            "total_events": len(events),
            "scenarios":    len(scenarios),
            "events":       [e.to_dict() for e in events[:100]],
            "attack_scenarios": scenarios,
            "mitre_coverage": {e.mitre_tactic for e in events if e.mitre_tactic},
        }
        if output_path:
            analyzer.generate_html_timeline(events, scenarios, output_path)
            result["report"] = output_path
        return result

    def run_advanced_analysis(self) -> dict:
        """고급 로그 패턴 분석 (브루트포스·스캔도구·유출징후 등)"""
        from forensic.analyzers import LogPatternAnalyzer
        analyzer = LogPatternAnalyzer(base_dir=str(self.base_dir))
        return analyzer.run_full_analysis()


    def prioritize_with_epss(self, findings: list,
                              kr_alert_boost: float = 1.0) -> list:
        """EPSS 점수 + KEV 기반 위험 우선순위 재산정"""
        try:
            from cve_pipeline.epss_scorer import EPSSScorer
            scorer = EPSSScorer()
            scorer.load_kev()
            return scorer.prioritize_findings(findings, kr_alert_boost)
        except Exception as e:
            import logging
            logging.getLogger(__name__).warning("EPSS 우선순위화 실패: %s", e)
            return findings

    def create_tickets(self, findings: list,
                       config: dict = None) -> dict:
        """CRITICAL/HIGH 발견 → GitHub Issues / JIRA 티켓 자동 생성"""
        from forensic.reporters import TicketCreator
        tc = TicketCreator(config=config or {})
        return tc.create_tickets(findings)


    def collect_userdata(self, incremental: bool = True) -> Dict:
        """사용자 계정 AppData·캐시·로그 수집"""
        if self.userdata:
            return self.userdata.collect_all(incremental=incremental)
        return {"error": "UserdataCollector 사용 불가"}

    def get_userdata_sensitive(self, min_severity: str = "HIGH") -> List[Dict]:
        """민감 정보 발견 (주민번호·카드번호·AWS키 등)"""
        if self.userdata:
            return self.userdata.get_sensitive_findings(min_severity)
        return []

    def run_sigma(self, hours: int = 24) -> Dict:
        """SIGMA 규칙 기반 이벤트 상관관계 분석"""
        try:
            from forensic.analyzers.sigma_engine import SigmaEngine
            eng = SigmaEngine(db_path=str(self.base_dir/"sigma_results.db"),
                              base_dir=str(self.base_dir))
            return eng.run_all_rules(hours=hours)
        except Exception as e:
            return {"error": str(e)}

    def collect_sysmon(self, xml_path: str = None) -> Dict:
        """Sysmon XML 이벤트 수집 (Windows)"""
        try:
            from forensic.parsers.sysmon_xml_parser import SysmonXmlParser
            parser = SysmonXmlParser(db_path=str(self.base_dir/"sysmon_events.db"))
            if xml_path:
                return parser.parse_file(xml_path)
            return parser.collect_live()
        except Exception as e:
            return {"error": str(e)}

    def run_osquery(self) -> Dict:
        """osquery 보안 쿼리 실행"""
        try:
            from forensic.collectors.osquery_adapter import OsqueryAdapter
            adapter = OsqueryAdapter(db_path=str(self.base_dir/"osquery_results.db"))
            return adapter.run_security_queries()
        except Exception as e:
            return {"error": str(e)}

    def vt_scan(self, scan_processes: bool = True,
              scan_forensic: bool = True) -> Dict:
        """VirusTotal 통합 스캔 (프로세스+포렌식+다운로드)"""
        if self.vt:
            return self.vt.run_full_scan(
                scan_processes=scan_processes,
                scan_forensic=scan_forensic,
                forensic_dir=str(self.base_dir),
            )
        return {"error": "VirusTotalScanner 없음"}

    def vt_check(self, file_path: str = None,
                  sha256: str = None) -> Dict:
        """단일 파일/해시 VT 조회"""
        if self.vt:
            return self.vt.check_file_hash(file_path=file_path, sha256=sha256) or {}
        return {"error": "VT 없음"}


    def analyze_memory(self, max_procs: int = 10) -> Dict:
        """메모리 분석 (RAMMap/VMMap 방식) — RWX·인젝션 탐지"""
        try:
            from forensic.collectors.memory_analyzer import MemoryAnalyzer
            ma = MemoryAnalyzer(db_path=str(self.base_dir / "memory.db"))
            return ma.scan_all_processes(max_procs=max_procs)
        except Exception as e:
            return {"error": str(e)}

    def detect_rootkits(self) -> Dict:
        """루트킷 탐지 (rkhunter/chkrootkit/KnockKnock 방식)"""
        try:
            from forensic.collectors.rootkit_detector import RootkitDetector
            rd = RootkitDetector(db_path=str(self.base_dir / "rootkit.db"))
            return rd.scan()
        except Exception as e:
            return {"error": str(e)}

    def audit_file_snapshot(self) -> Dict:
        """파일 감시 스냅샷 (Process Monitor 방식) — 웹셸·백도어 탐지"""
        try:
            from forensic.collectors.file_watcher import FileWatcher
            fw = FileWatcher(db_path=str(self.base_dir / "file_events.db"))
            return fw.audit_snapshot()
        except Exception as e:
            return {"error": str(e)}

    def start_file_watch(self, on_alert=None) -> bool:
        """실시간 파일 감시 시작 (inotify/FSEvents/WinAPI)"""
        try:
            from forensic.collectors.file_watcher import FileWatcher
            self._fw = FileWatcher(
                db_path=str(self.base_dir / "file_events.db"),
                on_alert=on_alert,
            )
            return self._fw.start()
        except Exception as e:
            return False

    def generate_report(self, output_path: str = "./forensic_report.html") -> str:
        """HTML 리포트 생성"""
        from forensic.reporters import ForensicHTMLReporter
        reporter = ForensicHTMLReporter(base_dir=str(self.base_dir))
        return reporter.generate(output_path)

    def stats(self) -> Dict:
        """통합 통계"""
        return {
            "os":       self.os_collector.stats(),
            "browser":  self.browser.stats(),
            "solution": self.solution.stats(),
        }
