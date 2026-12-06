"""
tests/test_integration_full.py
NextSAST v7.1 — 전체 통합 시나리오 테스트

실제 사용 흐름을 시뮬레이션하는 End-to-End 시나리오 테스트
"""
import os, sys, json, tempfile
import pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class TestFullScenario:
    """
    시나리오 1: 코드 스캔 → VT 교차 → SIGMA 분석 → 패치 제안 → 티켓
    """

    SAMPLE_FINDINGS = [
        {"rule_id":"ULTRA-SQLI-001","severity":"CRITICAL",
         "message":"SQL Injection","filepath":"app/db.py","line":45,
         "cve":"CVE-2023-12345"},
        {"rule_id":"ULTRA-HARDCODE-001","severity":"HIGH",
         "message":"하드코딩된 AWS 키","filepath":"config.py","line":12},
        {"rule_id":"ULTRA-PII-KR-001","severity":"CRITICAL",
         "message":"주민번호 패턴","filepath":"user.py","line":78},
    ]

    def test_scenario_patch_snippets(self):
        """코드 발견 → 패치 스니펫 생성"""
        from scanner.patch_snippet_generator import PatchSnippetGenerator
        gen     = PatchSnippetGenerator()
        patches = gen.get_for_findings(self.SAMPLE_FINDINGS)
        assert len(patches) >= 2
        # SQL 인젝션 패치 확인
        sqli_patch = next((p for p in patches
                           if p["rule_id"]=="ULTRA-SQLI-001"), None)
        assert sqli_patch is not None
        assert sqli_patch["has_patch"]
        assert "cursor.execute" in sqli_patch["snippet"]["after"]

    def test_scenario_pr_body(self):
        """코드 발견 → GitHub PR 본문 생성"""
        from scanner.patch_snippet_generator import PatchSnippetGenerator
        gen  = PatchSnippetGenerator()
        body = gen.generate_pr_body(self.SAMPLE_FINDINGS)
        assert "NextSAST" in body
        assert "ULTRA-SQLI-001" in body
        assert "Before" in body
        assert "After" in body

    def test_scenario_sarif_export(self):
        """코드 발견 → SARIF 2.1.0 내보내기"""
        from reports.unified_sarif import build_unified_sarif
        sarif = build_unified_sarif(
            code_findings=self.SAMPLE_FINDINGS,
            meta={"project":"test","commit":"abc123"},
        )
        assert sarif["version"] == "2.1.0"
        runs = sarif["runs"]
        assert len(runs) >= 1
        results = runs[0]["results"]
        assert len(results) == len(self.SAMPLE_FINDINGS)
        assert results[0]["ruleId"] == "ULTRA-SQLI-001"
        assert results[0]["level"] == "error"

    def test_scenario_sarif_vt_merge(self):
        """VT + 코드 결과 SARIF 병합"""
        from reports.unified_sarif import build_unified_sarif
        vt_results = [
            {"sha256":"a"*64,"severity":"CRITICAL","file_name":"malware.exe",
             "detected_by":35,"total_engines":70,
             "malware_names":["Ransomware.WannaCry"],
             "trusted_engines":{"AhnLab-V3":"Ransomware"},
             "vt_link":"https://www.virustotal.com/gui/file/aaa"},
        ]
        sarif = build_unified_sarif(
            code_findings=self.SAMPLE_FINDINGS,
            vt_findings=vt_results,
        )
        assert len(sarif["runs"]) >= 2
        total = sarif["properties"]["total_results"]
        assert total >= len(self.SAMPLE_FINDINGS) + len(vt_results)

    def test_scenario_orchestrator_builtin(self):
        """에이전트 오케스트레이터 — 빌트인 에이전트 실행"""
        from agents.orchestrator import AgentOrchestrator
        orch = AgentOrchestrator(max_workers=2, timeout_sec=10)
        result = orch.run_all(
            findings    = self.SAMPLE_FINDINGS,
            agent_ids   = [1, 2, 3, 4],
            run_forensic= False,
            run_sysmon  = False,
            run_vt      = False,
            parallel    = False,
        )
        assert result["agents_run"] == 4
        assert result["exit_code"] >= 0
        assert "rig" in result
        assert result["rig"]["severity_counts"]["CRITICAL"] >= 1

    def test_scenario_rig_risk_score(self):
        """RIG 위험 점수 계산"""
        from agents.orchestrator import AgentOrchestrator
        orch = AgentOrchestrator()
        rig  = orch._build_rig([], self.SAMPLE_FINDINGS)
        assert rig["severity_counts"]["CRITICAL"] == 2
        assert rig["severity_counts"]["HIGH"] == 1
        assert rig["risk_score"] > 0
        assert rig["risk_score"] <= 100

    def test_scenario_sigma_rules_coverage(self):
        """SIGMA 규칙 — 11개 MITRE ATT&CK 전술 커버 확인"""
        from forensic.analyzers.sigma_engine import BUILTIN_SIGMA_RULES
        tactics = {r.get("tactic","") for r in BUILTIN_SIGMA_RULES}
        required = {"Initial Access","Execution","Persistence",
                    "Privilege Escalation","Defense Evasion",
                    "Credential Access","Exfiltration","Impact"}
        for t in required:
            assert t in tactics, f"전술 누락: {t}"

    def test_scenario_incident_response_plan(self, tmp_path):
        """사고 대응 계획 생성"""
        from scanner.remediation_advisor import RemediationAdvisor
        advisor = RemediationAdvisor()
        plan = advisor.build_incident_response_plan(
            vt_result     = {"summary":{"malicious":3}},
            sysmon_result = {"summary":{"critical":2}},
            sigma_result  = {"chains":[
                {"attack_name":"랜섬웨어 공격","tactics":["Initial Access","Impact"]}
            ]},
        )
        assert "immediate" in plan
        assert "long_term" in plan
        assert len(plan["immediate"]) >= 2

    def test_scenario_legal_evidence(self, tmp_path):
        """법적 증거 보고서 생성"""
        from forensic.reporters.legal_evidence_reporter import LegalEvidenceReporter
        reporter = LegalEvidenceReporter(base_dir=str(tmp_path))
        out = reporter.generate(
            findings  = self.SAMPLE_FINDINGS,
            vt_result = {"summary":{"malicious":1}},
            output_path = str(tmp_path/"evidence.html"),
        )
        assert os.path.exists(out)
        content = open(out, encoding='utf-8').read()
        assert "Chain of Custody" in content
        assert "NextSAST" in content
        assert "주민번호" in content or "SHA-256" in content

    def test_scenario_full_pipeline_modules(self):
        """전체 파이프라인 모듈 임포트 확인"""
        modules = [
            "rules.world_class",
            "forensic.forensic_engine",
            "forensic.analyzers.sigma_engine",
            "forensic.parsers.sysmon_xml_parser",
            "forensic.collectors.sysmon_collector",
            "forensic.collectors.memory_analyzer",
            "forensic.collectors.rootkit_detector",
            "forensic.collectors.file_watcher",
            "forensic.collectors.virustotal_scanner",
            "forensic.collectors.osquery_adapter",
            "global_intel.collectors.intl_agency_collector",
            "global_intel.collectors.continuous_updater",
            "scanner.patch_snippet_generator",
            "scanner.remediation_advisor",
            "agents.orchestrator",
            "reports.unified_sarif",
            "forensic.reporters.legal_evidence_reporter",
            "forensic.reporters.notification_reporter",
            "forensic.reporters.ticket_creator",
        ]
        import importlib
        for mod in modules:
            try:
                importlib.import_module(mod)
            except Exception as e:
                pytest.fail(f"모듈 로드 실패: {mod} — {e}")


class TestVEXGenerator:
    """VEX CycloneDX 생성기 테스트"""

    SAMPLE_FINDINGS = [
        {"rule_id":"ULTRA-SQLI-001","severity":"CRITICAL",
         "cve":"CVE-2023-12345","cvss_score":9.8,"filepath":"app.py"},
        {"rule_id":"ULTRA-HARDCODE-001","severity":"HIGH",
         "cve":"CVE-2024-0001","cvss_score":7.5,"filepath":"config.py"},
    ]

    def test_vex_basic_structure(self):
        from reports.vex_generator import build_vex_document
        vex = build_vex_document("TestApp","1.0.0",[])
        assert vex["bomFormat"] == "CycloneDX"
        assert vex["specVersion"] == "1.6"
        assert "metadata" in vex
        assert "vulnerabilities" in vex

    def test_vex_from_scan_results(self):
        from reports.vex_generator import vex_from_scan_results
        vex = vex_from_scan_results(self.SAMPLE_FINDINGS,
                                     "TestApp","1.0.0")
        vulns = vex["vulnerabilities"]
        assert len(vulns) == 2
        cve_ids = [v["id"] for v in vulns]
        assert "CVE-2023-12345" in cve_ids
        assert "CVE-2024-0001"  in cve_ids

    def test_vex_affected_status(self):
        from reports.vex_generator import vex_from_scan_results
        vex = vex_from_scan_results(self.SAMPLE_FINDINGS)
        crit_vuln = next(v for v in vex["vulnerabilities"]
                         if v["id"]=="CVE-2023-12345")
        assert crit_vuln["analysis"]["state"] == "affected"

    def test_vex_empty_findings(self):
        from reports.vex_generator import vex_from_scan_results
        vex = vex_from_scan_results([])
        assert vex["vulnerabilities"] == []

    def test_vex_save(self, tmp_path):
        from reports.vex_generator import vex_from_scan_results, save_vex
        vex  = vex_from_scan_results(self.SAMPLE_FINDINGS)
        out  = str(tmp_path/"test.vex.json")
        path = save_vex(vex, out)
        assert os.path.exists(path)
        import json
        loaded = json.loads(open(path).read())
        assert loaded["bomFormat"] == "CycloneDX"

    def test_vex_statuses_valid(self):
        from reports.vex_generator import VEX_STATUSES
        assert "affected"            in VEX_STATUSES
        assert "not_affected"        in VEX_STATUSES
        assert "fixed"               in VEX_STATUSES
        assert "under_investigation" in VEX_STATUSES

    def test_vex_no_duplicate_cves(self):
        """같은 CVE 중복 없음"""
        from reports.vex_generator import vex_from_scan_results
        findings = [
            {"cve":"CVE-2021-44228","severity":"CRITICAL"},
            {"cve":"CVE-2021-44228","severity":"CRITICAL"},  # 중복
        ]
        vex = vex_from_scan_results(findings)
        assert len(vex["vulnerabilities"]) == 1


class TestKRAPTHunting:
    """KR APT 위협 헌팅 통합 테스트"""

    def test_kr_apt_queries_in_library(self):
        from scanner.threat_hunt_library import BUILTIN_HUNT_QUERIES
        kr = [q for q in BUILTIN_HUNT_QUERIES if q.get("group")=="kr_apt"]
        assert len(kr) >= 5

    def test_kr_apt_query_ids(self):
        from scanner.threat_hunt_library import BUILTIN_HUNT_QUERIES
        kr  = [q for q in BUILTIN_HUNT_QUERIES if q.get("group")=="kr_apt"]
        ids = [q["id"] for q in kr]
        assert "KR-APT-001" in ids
        assert "KR-APT-005" in ids

    def test_kr_apt_query_fields(self):
        from scanner.threat_hunt_library import BUILTIN_HUNT_QUERIES
        for q in BUILTIN_HUNT_QUERIES:
            if q.get("group") == "kr_apt":
                assert "name" in q
                assert "query" in q
                assert "severity" in q
                assert q["severity"] == "CRITICAL"

    def test_total_hunt_queries(self):
        from scanner.threat_hunt_library import BUILTIN_HUNT_QUERIES
        assert len(BUILTIN_HUNT_QUERIES) >= 34


class TestOmniCVEFusion:
    """OmniCVE Fusion Engine 통합 테스트"""

    @pytest.fixture
    def fusion(self, tmp_path):
        os.makedirs(str(tmp_path/"forensic_data"), exist_ok=True)
        from cve_pipeline.omnicve_fusion import OmniCVEFusion
        return OmniCVEFusion(db_path=str(tmp_path/"forensic_data/test.db"))

    def test_qrs_log4shell(self):
        from cve_pipeline.omnicve_fusion import QuantumRiskScorer
        qrs = QuantumRiskScorer.calc(cvss=10.0, epss=0.97, in_kev=True,
                                      published="2021-12-09", attack_complexity="LOW",
                                      kr_relevance=1.8, sightings=500)
        assert qrs["qrs"] >= 80
        assert qrs["grade"] == "CRITICAL"
        assert qrs["dimensions"]["d3_kev"] == 20.0

    def test_qrs_low_risk(self):
        from cve_pipeline.omnicve_fusion import QuantumRiskScorer
        qrs = QuantumRiskScorer.calc(cvss=2.0, epss=0.001, in_kev=False)
        assert qrs["qrs"] < 20
        assert qrs["grade"] in ("LOW","MEDIUM")

    def test_qrs_all_dimensions(self):
        from cve_pipeline.omnicve_fusion import QuantumRiskScorer
        qrs = QuantumRiskScorer.calc(cvss=9.8, epss=0.5, in_kev=False)
        dims = qrs["dimensions"]
        assert all(k in dims for k in ["d1_cvss","d2_epss","d3_kev",
                                         "d4_temporal","d5_complexity","d6_kr","d7_sightings"])

    def test_cwe_top25_count(self):
        from cve_pipeline.omnicve_fusion import CWE_TOP25_2023
        assert len(CWE_TOP25_2023) == 25
        ranks = [r for r,(cwe,name,score) in enumerate(CWE_TOP25_2023,1)]
        assert ranks[0] == 1

    def test_owasp_top10_count(self):
        from cve_pipeline.omnicve_fusion import OWASP_TOP10_2021
        assert len(OWASP_TOP10_2021) == 10
        assert "A01" in OWASP_TOP10_2021
        assert "A10" in OWASP_TOP10_2021

    def test_cwe_capec_attack_map(self):
        from cve_pipeline.omnicve_fusion import CWE_CAPEC_ATTACK_MAP
        assert "CWE-89" in CWE_CAPEC_ATTACK_MAP  # SQLi
        assert "CWE-79" in CWE_CAPEC_ATTACK_MAP  # XSS
        assert "CWE-78" in CWE_CAPEC_ATTACK_MAP  # CMDi
        assert "CWE-918" in CWE_CAPEC_ATTACK_MAP  # SSRF
        for cwe_id, info in CWE_CAPEC_ATTACK_MAP.items():
            assert "name"   in info, f"{cwe_id}: name 없음"
            assert "capec"  in info, f"{cwe_id}: capec 없음"
            assert "attack" in info, f"{cwe_id}: attack 없음"
            assert "owasp"  in info, f"{cwe_id}: owasp 없음"

    def test_get_cwe_info(self, fusion):
        info = fusion.get_cwe_info("CWE-89")
        assert info is not None
        assert "SQL" in info.get("name","")
        assert info.get("owasp_category","") != ""

    def test_get_cwe_unknown(self, fusion):
        info = fusion.get_cwe_info("CWE-9999")
        assert info is None

    def test_map_finding_to_cwe(self, fusion):
        assert fusion.map_finding_to_cwe("ULTRA-SQLI-001") == "CWE-89"
        assert fusion.map_finding_to_cwe("ULTRA-XSS-001")  == "CWE-79"
        assert fusion.map_finding_to_cwe("ULTRA-CMD-001")  == "CWE-78"
        assert fusion.map_finding_to_cwe("ULTRA-PATH-001") == "CWE-22"
        assert fusion.map_finding_to_cwe("ULTRA-UNKNOWN")  is None

    def test_enrich_finding(self, fusion):
        finding = {
            "rule_id":"ULTRA-SQLI-001","severity":"CRITICAL",
            "filepath":"app.py","line":42,
        }
        enriched = fusion.enrich_finding(finding)
        assert enriched["cwe"]        == "CWE-89"
        assert enriched["cwe_name"]   == "SQL Injection"
        assert "A03" in enriched.get("owasp","")
        assert enriched["patch_guide"] != ""
        assert isinstance(enriched["qrs"], float)
        assert isinstance(enriched["capec_ids"], list)
        assert isinstance(enriched["attack_ids"], list)

    def test_enrich_finding_xss(self, fusion):
        finding = {"rule_id":"ULTRA-XSS-001","severity":"HIGH"}
        enriched = fusion.enrich_finding(finding)
        assert enriched["cwe"] == "CWE-79"
        assert "html" in enriched["patch_guide"].lower() or "escape" in enriched["patch_guide"].lower()

    def test_stats(self, fusion):
        s = fusion.stats()
        assert "total_cves"   in s
        assert "cwe_entries"  in s
        assert s["cwe_entries"] == 25
        assert s["owasp_top10"] == 10
        assert s["cwe_top25"]   == 25

    def test_search_local_empty_db(self, fusion):
        results = fusion.search_local("log4shell")
        assert isinstance(results, list)

    def test_qrs_kev_multiplier(self):
        """KEV는 큰 가중치"""
        from cve_pipeline.omnicve_fusion import QuantumRiskScorer
        kev_on  = QuantumRiskScorer.calc(cvss=5.0, in_kev=True)
        kev_off = QuantumRiskScorer.calc(cvss=5.0, in_kev=False)
        assert kev_on["qrs"] > kev_off["qrs"] + 15


class TestSnykStyleReporter:
    def test_generate_empty(self):
        from reports.snyk_style_reporter import generate_snyk_report
        html = generate_snyk_report([])
        assert "NextSAST" in html
        assert "Developer Security Report" in html

    def test_generate_with_findings(self):
        from reports.snyk_style_reporter import generate_snyk_report
        findings = [
            {"rule_id":"ULTRA-SQLI-001","severity":"CRITICAL","filepath":"app.py","line":10},
            {"rule_id":"ULTRA-XSS-001","severity":"HIGH","filepath":"views.py","line":20},
        ]
        html = generate_snyk_report(findings)
        assert "ULTRA-SQLI-001" in html
        assert "CRITICAL" in html
        assert "HIGH" in html

    def test_generate_with_omnicve(self, tmp_path):
        from reports.snyk_style_reporter import generate_snyk_report
        from cve_pipeline.omnicve_fusion import OmniCVEFusion
        os.makedirs(str(tmp_path/"forensic_data"), exist_ok=True)
        fusion   = OmniCVEFusion(db_path=str(tmp_path/"forensic_data/f.db"))
        findings = [{"rule_id":"ULTRA-SQLI-001","severity":"CRITICAL"}]
        html     = generate_snyk_report(findings, omnicve=fusion)
        assert "CWE-89" in html
        assert "SQL" in html

    def test_generate_output_file(self, tmp_path):
        from reports.snyk_style_reporter import generate_snyk_report
        out  = str(tmp_path/"report.html")
        html = generate_snyk_report([], output_path=out)
        assert os.path.exists(out)


class TestOSVAndAssetRisk:
    def test_osv_adapter_init(self):
        from cve_pipeline.osv_adapter import OSVAdapter, ECOSYSTEMS
        adapter = OSVAdapter()
        assert adapter is not None
        assert "PyPI" in ECOSYSTEMS.values()
        assert "npm"  in ECOSYSTEMS.values()

    def test_cvedetails_adapter(self):
        from cve_pipeline.cvedetails_adapter import CVEDetailsAdapter, MAJOR_PRODUCTS
        adapter = CVEDetailsAdapter()
        assert "egov"       in MAJOR_PRODUCTS  # 한국 특화
        assert "gnuboard"   in MAJOR_PRODUCTS
        assert "apache_log4j" in MAJOR_PRODUCTS
        assert MAJOR_PRODUCTS["egov"]["kr"] >= 2.0
        s = adapter.stats()
        assert "kr_products" in s

    def test_asset_risk_manager(self, tmp_path):
        from scanner.asset_risk_manager import AssetRiskManager, NEXPOSE_RISK_GRADES
        mgr = AssetRiskManager(db_path=str(tmp_path/"asset.db"))
        assert len(NEXPOSE_RISK_GRADES) == 4
        assert "CRITICAL" in NEXPOSE_RISK_GRADES

        # 자산 등록
        aid = mgr.register_asset({
            "name":"prod-server","type":"server",
            "criticality":"production","ip":"10.0.0.1",
        })
        assert aid is not None

        # 취약점 매핑
        findings = [
            {"rule_id":"ULTRA-SQLI-001","severity":"CRITICAL","cvss_v3":9.8,"qrs":85.0},
            {"rule_id":"ULTRA-XSS-001", "severity":"HIGH",    "cvss_v3":7.5,"qrs":62.0},
        ]
        mgr.map_findings_to_assets(findings, aid)

        # 대시보드
        dash = mgr.get_risk_dashboard()
        assert "total_assets" in dash
        assert dash["total_assets"] >= 1

        # 수정 대기열
        queue = mgr.remediation_queue()
        assert isinstance(queue, list)

    def test_ai_guardian_fallback(self):
        """API 키 없어도 기본 설명 제공"""
        from agent_ext.agent19_ai_guardian import Agent19AIGuardian
        guardian = Agent19AIGuardian(api_key="")
        assert not guardian.is_available()

        finding = {"rule_id":"ULTRA-SQLI-001","severity":"CRITICAL"}
        result  = guardian.explain_vulnerability(finding)
        assert "ai_explanation" in result
        explain = result["ai_explanation"]
        assert "fix_guide" in explain
        assert "what" in explain
        assert explain["priority"] == "즉시"

    def test_ai_guardian_xss(self):
        from agent_ext.agent19_ai_guardian import Agent19AIGuardian
        guardian = Agent19AIGuardian(api_key="")
        result   = guardian.explain_vulnerability(
            {"rule_id":"ULTRA-XSS-001","severity":"HIGH"})
        explain  = result["ai_explanation"]
        assert "html" in explain.get("fix_guide","").lower() or \
               "escape" in explain.get("fix_guide","").lower()

    def test_ai_guardian_team_report(self):
        from agent_ext.agent19_ai_guardian import Agent19AIGuardian
        guardian = Agent19AIGuardian(api_key="")
        report   = guardian.generate_team_report(
            [{"rule_id":"ULTRA-SQLI-001","severity":"CRITICAL"}],
            project="테스트 프로젝트",
        )
        assert "NextSAST" in report
        assert "CRITICAL" in report

    def test_agent_catalog_21(self):
        from agents.orchestrator import AGENT_CATALOG
        assert len(AGENT_CATALOG) >= 21
        assert 19 in AGENT_CATALOG
        assert 20 in AGENT_CATALOG
        assert 21 in AGENT_CATALOG
        assert AGENT_CATALOG[19]["name"] == "AI Guardian"


class TestKISAGuide:
    def test_guide_count(self):
        from kisa.kisa_remediation_guide import KISARemediationGuide, KISA_VULN_GUIDE
        g = KISARemediationGuide()
        assert len(KISA_VULN_GUIDE) >= 15
        s = g.stats()
        assert s["total_guides"] >= 15
        assert s["kr_specific"] >= 4

    def test_sv1_sql_injection(self):
        from kisa.kisa_remediation_guide import KISARemediationGuide
        g = KISARemediationGuide()
        guide = g.get_guide("SV-1")
        assert guide is not None
        assert "SQL" in guide["name"]
        assert "python" in guide["countermeasure"]
        assert guide["cwe"] == "CWE-89"

    def test_find_by_rule(self):
        from kisa.kisa_remediation_guide import KISARemediationGuide
        g = KISARemediationGuide()
        assert g.find_by_rule("ULTRA-SQLI-001")["sv_id"] == "SV-1"
        assert g.find_by_rule("ULTRA-XSS-001")["sv_id"]  == "SV-2"
        assert g.find_by_rule("ULTRA-CMD-001")["sv_id"]   == "SV-4"
        assert g.find_by_rule("UNKNOWN-999") is None

    def test_crypto_md5_deprecated(self):
        from kisa.kisa_remediation_guide import KISARemediationGuide
        g = KISARemediationGuide()
        result = g.check_crypto_compliance("MD5")
        assert result["compliant"] is False
        assert result["status"] == "deprecated"

    def test_crypto_aes256_ok(self):
        from kisa.kisa_remediation_guide import KISARemediationGuide
        g = KISARemediationGuide()
        result = g.check_crypto_compliance("AES-256")
        assert result["compliant"] is True

    def test_kr_specific_guides(self):
        from kisa.kisa_remediation_guide import KISARemediationGuide
        g = KISARemediationGuide()
        kr = g.get_kr_specific_guides()
        assert len(kr) >= 3
        sv_ids = [guide["sv_id"] for guide in kr]
        assert "SV-40" in sv_ids  # 주민번호

    def test_isms_mapping(self):
        from kisa.kisa_remediation_guide import KISARemediationGuide
        g = KISARemediationGuide()
        controls = g.get_isms_controls("SV-1")
        assert len(controls) >= 2
        assert "2.6.4" in controls

    def test_egov_guide(self):
        from kisa.kisa_remediation_guide import KISA_VULN_GUIDE
        assert "SV-EG-1" in KISA_VULN_GUIDE
        assert "전자정부" in KISA_VULN_GUIDE["SV-EG-1"]["category"]


class TestSupplyChainAndContainer:
    def test_supply_chain_typosquatting(self, tmp_path):
        from scanner.supply_chain_analyzer import SupplyChainAnalyzer
        req = tmp_path / "requirements.txt"
        req.write_text("numpi==1.23.0\nrequests==2.28.0\n")
        analyzer = SupplyChainAnalyzer(db_path=str(tmp_path/"sc.db"))
        findings = analyzer.analyze_requirements(str(req))
        ts = [f for f in findings if f.get("risk_type")=="typosquatting"]
        assert len(ts) >= 1
        assert "numpi" in ts[0]["package"]

    def test_supply_chain_version_unpinned(self, tmp_path):
        from scanner.supply_chain_analyzer import SupplyChainAnalyzer
        req = tmp_path / "requirements.txt"
        req.write_text("requests\nflask>=2.0\n")
        analyzer = SupplyChainAnalyzer(db_path=str(tmp_path/"sc.db"))
        findings = analyzer.analyze_requirements(str(req))
        unpinned = [f for f in findings if f.get("risk_type")=="version_unpinned"]
        assert len(unpinned) >= 1

    def test_slsa_assessment(self, tmp_path):
        from scanner.supply_chain_analyzer import SupplyChainAnalyzer
        analyzer = SupplyChainAnalyzer(db_path=str(tmp_path/"sc.db"))
        slsa = analyzer.slsa_assessment()
        assert slsa["framework"] == "SLSA"
        assert "L1" in slsa["levels"]
        assert "L4" in slsa["levels"]

    def test_supply_chain_stats(self, tmp_path):
        from scanner.supply_chain_analyzer import SupplyChainAnalyzer
        analyzer = SupplyChainAnalyzer(db_path=str(tmp_path/"sc.db"))
        s = analyzer.stats()
        assert s["known_malicious_db"] >= 5
        assert s["popular_packages"] >= 15
        assert s["slsa_support"] is True

    def test_container_dockerfile_rules(self):
        from scanner.container_security import ContainerSecurityScanner, DOCKERFILE_RULES
        sc = ContainerSecurityScanner()
        assert len(DOCKERFILE_RULES) >= 7
        s = sc.stats()
        assert s["dockerfile_rules"] >= 7

    def test_container_scan_dockerfile(self, tmp_path):
        from scanner.container_security import ContainerSecurityScanner
        df = tmp_path / "Dockerfile"
        df.write_text(
            "FROM ubuntu:latest\n"
            "USER root\n"
            "ENV PASSWORD=secret123\n"
            "RUN apt-get install -y curl\n"
        )
        sc      = ContainerSecurityScanner()
        results = sc.scan_dockerfile(str(df))
        sev_map = {f["rule_id"]:f["severity"] for f in results}
        assert "DC-001" in sev_map   # USER root
        assert "DC-002" in sev_map   # latest tag
        assert sev_map.get("DC-003") == "CRITICAL"  # ENV secret

    def test_k8s_rules_count(self):
        from scanner.container_security import K8S_SECURITY_RULES
        assert len(K8S_SECURITY_RULES) >= 5


class TestCWEHistorical:
    @pytest.fixture
    def cdb(self, tmp_path):
        os.makedirs(str(tmp_path/"fdata"), exist_ok=True)
        from standards.cwe_historical import CWEHistoricalDB
        return CWEHistoricalDB(str(tmp_path/"fdata/cwe.db"))

    def test_years_range(self, cdb):
        years = cdb.get_all_years()
        assert 2019 in years
        assert 2025 in years
        assert len(years) >= 7

    def test_top25_2025_count(self, cdb):
        top25 = cdb.get_top25(2025)
        assert len(top25) == 25

    def test_top25_2025_rank1_xss(self, cdb):
        """2025년 1위는 XSS (CWE-79)"""
        top = cdb.get_top25(2025)
        assert top[0]["cwe_id"] == "CWE-79"
        assert top[0]["rank"] == 1

    def test_top25_2025_buffer_overflows(self, cdb):
        """2025 신규: CWE-120·121·122 버퍼 오버플로 계열"""
        top = cdb.get_top25(2025)
        ids = [r["cwe_id"] for r in top]
        assert "CWE-120" in ids
        assert "CWE-121" in ids
        assert "CWE-122" in ids

    def test_compare_2023_2025(self, cdb):
        comp = cdb.compare_years(2023, 2025)
        new_ids = [r["cwe_id"] for r in comp["new_entries"]]
        assert "CWE-120" in new_ids  # 2025 신규

    def test_trend_cwe79(self, cdb):
        trend = cdb.trend_analysis("CWE-79")
        assert trend["cwe_id"] == "CWE-79"
        assert trend["best_rank"] == 1
        assert trend["years_present"] >= 7

    def test_all_historical_data(self):
        from standards.cwe_historical import CWE_TOP25_HISTORICAL
        for year, entries in CWE_TOP25_HISTORICAL.items():
            assert len(entries) == 25, f"{year}년: 25개 미만"
            ranks = [e[0] for e in entries]
            assert ranks == list(range(1,26)), f"{year}년 순위 오류"

    def test_stats(self, cdb):
        s = cdb.stats()
        assert s["total_entries"] >= 175  # 7년 * 25
        assert s["latest_year"] >= 2025


class TestOWASPHistorical:
    @pytest.fixture
    def odb(self, tmp_path):
        os.makedirs(str(tmp_path/"fdata"), exist_ok=True)
        from standards.owasp_historical import OWASPHistoricalDB
        return OWASPHistoricalDB(str(tmp_path/"fdata/owasp.db"))

    def test_versions_count(self, odb):
        assert len(odb.get_all_versions()) >= 8
        assert 2003 in odb.get_all_versions()
        assert 2025 in odb.get_all_versions()

    def test_owasp_2025_a01_broken_access(self, odb):
        items = odb.get_version(2025)
        a01 = items[0]
        assert a01["rank"] == 1
        assert "Broken Access Control" in a01["name"]

    def test_owasp_2025_new_items(self, odb):
        """2025 신규: Supply Chain + Exceptional Conditions"""
        items = odb.get_version(2025)
        new_names = [i["name"] for i in items if i.get("is_new")]
        assert any("Supply Chain" in n for n in new_names)
        assert any("Exceptional" in n for n in new_names)

    def test_owasp_2025_ssrf_merged(self, odb):
        """SSRF가 A01에 통합됨"""
        items = odb.get_version(2025)
        a01   = next(i for i in items if i["rank"]==1)
        assert "CWE-918" in a01["cwes"]  # SSRF CWE

    def test_cwe_to_owasp_mapping(self, odb):
        results = odb.find_by_cwe("CWE-79")
        assert len(results) >= 3  # 여러 연도에서 XSS 포함

    def test_version_2021_10_items(self, odb):
        items = odb.get_version(2021)
        assert len(items) == 10

    def test_first_version_2003(self, odb):
        items = odb.get_version(2003)
        assert len(items) == 10
        assert items[0]["name"] == "Unvalidated Input"


class TestISMSHistorical:
    @pytest.fixture
    def idb(self, tmp_path):
        os.makedirs(str(tmp_path/"fdata"), exist_ok=True)
        from standards.isms_historical import ISMSHistoricalDB
        return ISMSHistoricalDB(str(tmp_path/"fdata/isms.db"))

    def test_versions_count(self, idb):
        assert len(idb.get_all_versions()) >= 10
        assert 2013 in idb.get_all_versions()
        assert 2026 in idb.get_all_versions()

    def test_2023_current_99_controls(self, idb):
        v = idb.get_version(2023)
        assert v["total_controls"] == 99
        assert v["status"] == "official"

    def test_2026_predicted(self, idb):
        v = idb.get_version(2026)
        assert v["status"] == "예측/준비중"
        assert v["total_controls"] >= 100

    def test_2018_integration(self, idb):
        """2018: ISMS+PIMS 통합"""
        v = idb.get_version(2018)
        assert v["standard"] == "ISMS-P"
        assert "통합" in " ".join(v.get("major_changes",[]))

    def test_timeline_order(self, idb):
        tl    = idb.get_timeline()
        years = [t["year"] for t in tl]
        assert years == sorted(years)

    def test_compare_2023_2026(self, idb):
        comp = idb.compare_versions(2023, 2026)
        assert comp["controls_b"] > comp["controls_a"]
        assert comp["delta"] > 0

    def test_legal_framework(self, idb):
        legal = idb.get_legal_framework()
        assert "개인정보보호법" in legal
        assert "AI기본법"    in legal

    def test_stats(self, idb):
        s = idb.stats()
        assert s["latest_year"] == 2026
        assert s["total_versions"] >= 10


class TestStandardsUpdater:
    def test_full_stats(self, tmp_path):
        os.makedirs(str(tmp_path/"fdata"), exist_ok=True)
        from standards.standards_updater import StandardsUpdater
        upd = StandardsUpdater(str(tmp_path/"fdata"))
        stats = upd.full_stats()
        assert "cwe_top25"   in stats
        assert "owasp_top10" in stats
        assert "isms_p"      in stats
        assert stats["cwe_top25"]["latest"]   >= 2025
        assert stats["owasp_top10"]["latest"] >= 2025
        assert stats["isms_p"]["latest"]      >= 2026

    def test_schedule(self, tmp_path):
        os.makedirs(str(tmp_path/"fdata"), exist_ok=True)
        from standards.standards_updater import StandardsUpdater
        upd = StandardsUpdater(str(tmp_path/"fdata"))
        sched = upd.get_schedule()
        names = [s["standard"] for s in sched]
        assert "CWE_TOP25"   in names
        assert "OWASP_TOP10" in names
        assert "ISMS_P"      in names


class TestHistoricalDatabase:
    @pytest.fixture
    def db(self, tmp_path):
        from cve_pipeline.historical_db import HistoricalDatabase
        return HistoricalDatabase(db_path=str(tmp_path/"hist.db"))

    def test_cwe_years_available(self, db):
        years = db.available_years("cwe")
        assert 2023 in years
        assert 2025 in years
        assert 2026 in years
        assert len(years) >= 8

    def test_owasp_years(self, db):
        years = db.available_years("owasp")
        assert 2021 in years
        assert 2025 in years
        assert 2026 in years

    def test_isms_years(self, db):
        years = db.available_years("isms")
        assert 2023 in years
        assert 2026 in years
        assert len(years) >= 8

    def test_get_cwe_top25_2025(self, db):
        top = db.get_cwe_top25(2025)
        assert len(top) == 25
        assert top[0]["cwe_id"] in ("CWE-79","CWE-787")

    def test_get_cwe_top25_2026(self, db):
        top = db.get_cwe_top25(2026)
        assert len(top) == 25

    def test_get_owasp_2021(self, db):
        items = db.get_owasp(2021)
        assert len(items) == 10
        positions = [i["position"] for i in items]
        assert "A01" in positions
        assert "A10" in positions

    def test_get_owasp_2025(self, db):
        items = db.get_owasp(2025)
        assert len(items) == 10

    def test_get_isms_2023(self, db):
        data = db.get_isms_p(2023)
        assert data is not None
        assert data["controls"] == 102
        assert "ISMS-P" in data["standard"]

    def test_get_isms_2026_predicted(self, db):
        data = db.get_isms_p(2026)
        assert data is not None
        assert data["controls"] > 102

    def test_cwe_rank_trend_xss(self, db):
        trend = db.cwe_rank_trend("CWE-79")
        assert len(trend) >= 8
        years = [t["year"] for t in trend]
        assert 2023 in years
        assert 2025 in years
        assert 2026 in years

    def test_new_entries_by_year(self, db):
        new = db.new_entries_by_year(2024)
        assert isinstance(new, list)

    def test_persistent_cwes(self, db):
        persistent = db.top_persistent_cwes(3)
        assert isinstance(persistent, list)
        if persistent:
            assert "cwe_id" in persistent[0]

    def test_upsert_cwe(self, db):
        entries = [{"rank":1,"cwe_id":"CWE-999","name":"Test","score":99.9}]
        db.upsert_cwe_year(2030, entries)
        top = db.get_cwe_top25(2030)
        assert len(top) == 1
        assert top[0]["cwe_id"] == "CWE-999"

    def test_upsert_isms(self, db):
        db.upsert_isms_p(2030, {
            "title":"ISMS-P 2030","standard":"ISMS-P","controls":110,
            "changes":["AI 필수화"],"legal":"AI법"
        })
        data = db.get_isms_p(2030)
        assert data is not None
        assert data["controls"] == 110

    def test_stats(self, db):
        s = db.stats()
        assert s["incremental"] is True
        assert len(s["cwe_years"]) >= 8
        assert s["total_cwe_records"] >= 200


class TestQuantumSafeAndZeroDay:
    def test_pqc_rsa_unsafe(self):
        from scanner.quantum_safe_auditor import QuantumSafeAuditor
        aud = QuantumSafeAuditor()
        r = aud.check_algorithm_safety("RSA-2048")
        assert r["quantum_safe"] is False
        assert r["severity"] == "CRITICAL"
        assert "Shor" in r["reason"] or "shor" in r["threat"]

    def test_pqc_aes256_safe(self):
        from scanner.quantum_safe_auditor import QuantumSafeAuditor
        aud = QuantumSafeAuditor()
        r = aud.check_algorithm_safety("AES-256")
        assert r["quantum_safe"] is True

    def test_pqc_sha1_unsafe(self):
        from scanner.quantum_safe_auditor import QuantumSafeAuditor
        aud = QuantumSafeAuditor()
        r = aud.check_algorithm_safety("SHA-1")
        assert r["quantum_safe"] is False

    def test_pqc_migration_guide(self):
        from scanner.quantum_safe_auditor import QuantumSafeAuditor
        aud   = QuantumSafeAuditor()
        guide = aud.get_migration_guide()
        assert len(guide["phases"]) >= 4
        assert "FIPS 203" in guide["nist_standards"]
        assert "FIPS 204" in guide["nist_standards"]
        assert "FIPS 205" in guide["nist_standards"]

    def test_pqc_scan_file(self, tmp_path):
        from scanner.quantum_safe_auditor import QuantumSafeAuditor
        f = tmp_path / "crypto.py"
        f.write_text("import hashlib\nhash = hashlib.md5(data)\n")
        aud = QuantumSafeAuditor()
        findings = aud.scan_file(str(f))
        assert len(findings) >= 1
        assert any(f2["algorithm"] == "MD5" for f2 in findings)

    def test_pqc_nist_recommended(self):
        from scanner.quantum_safe_auditor import NIST_PQC_RECOMMENDED
        assert "ML-KEM" in NIST_PQC_RECOMMENDED
        assert "ML-DSA" in NIST_PQC_RECOMMENDED
        assert "SLH-DSA" in NIST_PQC_RECOMMENDED

    def test_pqc_vulnerable_algos(self):
        from scanner.quantum_safe_auditor import QUANTUM_VULNERABLE
        assert "RSA" in QUANTUM_VULNERABLE
        assert "ECDSA" in QUANTUM_VULNERABLE
        assert "MD5" in QUANTUM_VULNERABLE
        assert len(QUANTUM_VULNERABLE) >= 8

    def test_zeroday_init(self, tmp_path):
        from scanner.zeroday_intel import ZeroDayIntelligence, HIGH_RISK_PRODUCTS
        zd = ZeroDayIntelligence(db_path=str(tmp_path/"zd.db"))
        s  = zd.stats()
        assert "total_entries" in s
        assert len(HIGH_RISK_PRODUCTS) >= 8
        assert "egov_framework" in HIGH_RISK_PRODUCTS
        assert "hwp_hancom" in HIGH_RISK_PRODUCTS

    def test_zeroday_score_calc(self, tmp_path):
        from scanner.zeroday_intel import ZeroDayIntelligence
        zd = ZeroDayIntelligence(db_path=str(tmp_path/"zd.db"))
        score = zd._calc_zeroday_score(cvss=9.8,epss=0.95,in_kev=True,
                                        days_old=5,kr_risk=2.5)
        assert score > 70

    def test_continuous_updater(self, tmp_path):
        from global_intel.collectors.continuous_updater import (
            ContinuousUpdater, PRIORITY_SCHEDULE)
        u = ContinuousUpdater(db_path=str(tmp_path/"upd.db"))
        s = u.stats()
        assert s["priorities"] == 5
        assert len(PRIORITY_SCHEDULE) == 5
        schedule = u.get_schedule_status()
        assert len(schedule) == 5

    def test_multilang_rules(self):
        from rules.world_class.ultra_rules_multilang import MULTILANG_RULES_DICTS
        from collections import Counter
        assert len(MULTILANG_RULES_DICTS) >= 18
        langs = Counter(r["language"] for r in MULTILANG_RULES_DICTS)
        assert "kotlin"     in langs
        assert "swift"      in langs
        assert "rust"       in langs
        assert "typescript" in langs
        assert "r"          in langs


class TestMultiLangScanner:
    def test_detect_language(self):
        from scanner.multilang_scanner import MultiLangScanner
        scanner = MultiLangScanner()
        assert scanner.detect_language("app.py")    == "python"
        assert scanner.detect_language("Main.java") == "java"
        assert scanner.detect_language("app.kt")    == "kotlin"
        assert scanner.detect_language("app.swift") == "swift"
        assert scanner.detect_language("main.rs")   == "rust"
        assert scanner.detect_language("app.ts")    == "typescript"
        assert scanner.detect_language("analysis.R")== "r"
        assert scanner.detect_language("app.go")    == "go"

    def test_supported_languages(self):
        from scanner.multilang_scanner import MultiLangScanner, LANGUAGE_EXTENSIONS
        scanner = MultiLangScanner()
        info = scanner.supported_languages()
        assert info["total"] >= 22
        assert "kotlin" in info["languages"]
        assert "swift"  in info["languages"]
        assert "rust"   in info["languages"]

    def test_scan_kotlin_sqli(self, tmp_path):
        from scanner.multilang_scanner import MultiLangScanner
        f = tmp_path / "db.kt"
        f.write_text('db.rawQuery("SELECT * FROM users WHERE id = " + userId)\n')
        scanner  = MultiLangScanner()
        findings = scanner.scan_file(str(f))
        sqli = [fi for fi in findings if "SQLI" in fi.get("rule_id","") or "SQL" in fi.get("name","")]
        assert len(sqli) >= 1

    def test_scan_typescript_eval(self, tmp_path):
        from scanner.multilang_scanner import MultiLangScanner
        f = tmp_path / "app.ts"
        f.write_text("const result = eval(userInput);\n")
        scanner  = MultiLangScanner()
        findings = scanner.scan_file(str(f))
        assert len(findings) >= 1

    def test_scan_directory_empty(self, tmp_path):
        from scanner.multilang_scanner import MultiLangScanner
        scanner = MultiLangScanner()
        result  = scanner.scan_directory(str(tmp_path))
        assert result["scanned_files"] == 0
        assert result["total"] == 0

    def test_multilang_rules_count(self):
        from rules.world_class.ultra_rules_multilang import MULTILANG_RULES_DICTS
        assert len(MULTILANG_RULES_DICTS) >= 19
        by_lang = {}
        for r in MULTILANG_RULES_DICTS:
            l = r["language"]
            by_lang[l] = by_lang.get(l,0) + 1
        assert by_lang.get("kotlin","") >= 4
        assert by_lang.get("swift","")  >= 4
        assert by_lang.get("rust","")   >= 4
        assert by_lang.get("typescript","") >= 5
