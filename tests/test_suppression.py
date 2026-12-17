"""
tests/test_suppression.py — 주석·docstring 건너뛰기와 '봐주기' 표시

배경 (2026-12-17 6차 — 4차 정리)
  `nextsast` 자기탐지 484건을 파일·줄 단위로 열어 보니 세 가지가 섞여 있었다.
    ① 룰 설명을 적은 **주석·docstring** 이 취약 코드로 잡혔다(Ultra 엔진은 주석을 보지 않았다).
    ② 스캐너가 자기 **탐지 패턴 표**를 코드에 들고 있어 `(r"eval\\s*\\(", …)` 가 코드 실행으로,
       `"payloads": ["' OR '1'='1"]` 이 SQL 주입으로 잡혔다.
    ③ `data/snippets/*.json` 같은 **지식베이스**는 실행 코드가 아니다.

  이 파일은 ①의 '건너뛰기'와 ②의 '표시'를 (오탐 0건 · 실제 탐지 유지) 쌍으로 고정한다.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from rules import suppression  # noqa: E402


# ══════════════════════════════════════════════════════════════════════════════
# 1. 표시 문법
# ══════════════════════════════════════════════════════════════════════════════
class TestMarkers:
    def test_plain_ignore_suppresses_every_rule_on_that_line(self):
        assert suppression.line_ignores('x = os.system(cmd)  # nextsast:ignore', "KR-GOV-KISA-1-05-CMD-001")
        assert suppression.line_ignores('x = os.system(cmd)  # nextsast:ignore', "ULTRA-SQLI-001")

    def test_rule_specific_ignore_only_hits_that_rule(self):
        line = 'PATTERN = r"eval\\s*\\("  # nextsast:ignore KR-GOV-KISA-1-02-CODE-001'
        assert suppression.line_ignores(line, "KR-GOV-KISA-1-02-CODE-001")
        assert not suppression.line_ignores(line, "ULTRA-SQLI-001")

    def test_multiple_rules_and_case_insensitivity(self):
        line = "# nextsast:ignore ultra-sqli-001, kr-gov-kisa-1-01-sql-001"
        assert suppression.line_ignores(line, "ULTRA-SQLI-001")
        assert suppression.line_ignores(line, "KR-GOV-KISA-1-01-SQL-001")
        assert not suppression.line_ignores(line, "ULTRA-LOG-002")

    def test_reason_text_after_marker_is_ignored(self):
        line = 'KEY = "AKIAIOSFODNN7EXAMPLE"  # nextsast:ignore — AWS 공식 예시 키'
        assert suppression.line_ignores(line, "KR-GOV-KISA-2-02-HARDCODED-KEY")

    def test_line_marker_needs_a_real_marker(self):
        assert not suppression.line_ignores('x = os.system(cmd)  # no ignore here', "KR-GOV-KISA-1-05-CMD-001")

    def test_file_marker_must_be_in_the_header(self):
        text = "\n".join(["x = 1"] * 30 + ["# nextsast:ignore-file"])
        assert not suppression.file_ignores(text, "ULTRA-SQLI-001")

    def test_file_marker_in_header_suppresses_whole_file(self):
        text = '"""취약 예제 카탈로그"""\n# nextsast:ignore-file\nx = os.system(cmd)\n'
        assert suppression.file_ignores(text, "KR-GOV-KISA-1-05-CMD-001")

    def test_file_marker_can_name_rules(self):
        text = "# nextsast:ignore-file ULTRA-SQLI-001\nq = \"SELECT * FROM users\"\n"
        assert suppression.file_ignores(text, "ULTRA-SQLI-001")
        assert not suppression.file_ignores(text, "ULTRA-LOG-002")


# ══════════════════════════════════════════════════════════════════════════════
# 2. 주석·docstring 판별
# ══════════════════════════════════════════════════════════════════════════════
class TestNonCodeLines:
    def test_python_module_docstring_is_not_code(self):
        text = '"""Event 8 — CreateRemoteThread (원격 스레드 생성 → 인젝션)"""\nimport os\n'
        assert suppression.non_code_lines(text, "python") == {1}

    def test_function_docstring_multiline_is_not_code(self):
        text = ('def f():\n'
                '    """설명\n'
                '    os.system(cmd) 는 위험하다\n'
                '    """\n'
                '    return os.system("ls")\n')
        assert suppression.non_code_lines(text, "python") == {2, 3, 4}

    def test_comments_are_not_code(self):
        text = "# subprocess.run(cmd, shell=True) 는 금지\nx = 1\n"
        assert 1 in suppression.non_code_lines(text, "python")

    def test_code_is_not_skipped(self):
        text = "x = os.system(cmd)\n"
        assert suppression.non_code_lines(text, "python") == set()

    def test_comment_start_ignores_quoted_hash(self):
        line = 'url = "http://example.com/#frag"; x = 1  # 주석'
        start = suppression.comment_start(line, "python")
        assert start is not None and line[start:].startswith("# 주석")

    def test_comment_start_ignores_url_slashes(self):
        line = 'r = requests.get("http://api.example.com/v1")'
        assert suppression.comment_start(line, "javascript") is None

    def test_broken_python_still_skips_comment_lines(self):
        text = "def f(:\n# 설명\n"
        assert 2 in suppression.non_code_lines(text, "python")


# ══════════════════════════════════════════════════════════════════════════════
# 3. 엔진 통합 — L1 · Ultra 가 같은 기준으로 건너뛴다
# ══════════════════════════════════════════════════════════════════════════════
@pytest.fixture(scope="module")
def l1():
    from scanner.hybrid_runner import L1Engine
    return L1Engine()


@pytest.fixture(scope="module")
def ultra():
    from rules.world_class import get_ultra_engine
    return get_ultra_engine()


class TestEngineIntegration:
    def test_l1_skips_marker_line(self, l1):
        code = 'import os\nos.system(cmd)  # nextsast:ignore — 데모 예시\n'
        assert not [f for f in l1.analyze("a.py", code, "python") if f.rule_id.endswith("CMD-001")]

    def test_l1_still_reports_without_marker(self, l1):
        code = 'import os\nos.system(cmd)\n'
        assert [f for f in l1.analyze("a.py", code, "python") if f.rule_id.endswith("CMD-001")]

    def test_ultra_skips_comment_line(self, ultra):
        code = '# payloads: ["\' OR \'1\'=\'1", "1 UNION SELECT null,username,password FROM users--"]\n'
        assert not ultra.scan_text(code, "python", "a.py")

    def test_ultra_skips_python_docstring(self, ultra):
        code = '"""Event 8 — CreateRemoteThread (원격 스레드 생성 → 인젝션)"""\nimport os\n'
        assert not ultra.scan_text(code, "python", "a.py")

    def test_ultra_skips_trailing_comment_text(self, ultra):
        code = 'x = 1  # subprocess.run(["bash", "-lc", cmd]) 는 게이트가 막는다\n'
        assert not ultra.scan_text(code, "python", "a.py")

    def test_ultra_skips_marked_line_only(self, ultra):
        code = ('payloads = ["169.254.169.254"]  # nextsast:ignore — POC 페이로드 카탈로그\n'
                'probe = "169.254.169.254"\n')
        found = ultra.scan_text(code, "python", "a.py")
        assert [f["line"] for f in found] == [2]

    def test_ultra_reports_real_usage(self, ultra):
        code = 'r = requests.get("http://api.example.com/v1/users")\n'
        assert any(f["rule_id"] == "ULTRA-TLS-002" for f in ultra.scan_text(code, "python", "a.py"))

    def test_file_marker_silences_file_in_both_engines(self, l1, ultra):
        code = ('# nextsast:ignore-file — 취약 예제 카탈로그\n'
                'q = "SELECT * FROM users WHERE id = " + user_id\n'
                'os.system(cmd)\n')
        assert not l1.analyze("a.py", code, "python")
        assert not ultra.scan_text(code, "python", "a.py")

    def test_file_marker_does_not_leak_outside_window(self, l1):
        code = "x = 1\n" * 30 + '# nextsast:ignore-file\nimport os\nos.system(cmd)\n'
        assert [f for f in l1.analyze("a.py", code, "python") if f.rule_id.endswith("CMD-001")]


# ══════════════════════════════════════════════════════════════════════════════
# 4. 자기탐지 상한 — 스캐너가 자기 실행 코드에서 스스로를 잡지 않는다
# ══════════════════════════════════════════════════════════════════════════════
class TestSelfScanCeiling:
    """픽스처(rules/·samples/·tests/·data/snippets/)를 뺀 **실행 코드**만 스캔한다.

    조직 전수 스캔(run_org_scan.py)과 같은 파일 정책이다. 새 코드가 자기탐지를 만들면
    여기서 먼저 멈춘다 — 리포트에 "우리 도구가 자기 코드에서 484건"이 다시 쌓이지 않게.
    """

    # `logs/`·`output/`·`nextsast-results/`: 실행 산출물(.gitignore 대상이라 저장소에는 없다)
    EXCLUDE_DIRS = {"__pycache__", ".git", ".pytest_cache", ".venv", "venv", "node_modules",
                    "nextsast-results", "logs", "output"}
    EXCLUDE_PREFIXES = ("rules/", "samples/", "tests/", "data/snippets/")
    EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rb", ".php", ".cs",
            ".yml", ".yaml", ".tf", ".json", ".sh"}

    # `.github/workflows/ci.yml` 의 두 건은 **고칠 수 있는데 아직 못 올린 것**이다 —
    # 시크릿 스캔 단계 추가·`pip install pyflakes==3.2.0` 고정은 GitHub App 의 `workflows`
    # 권한이 없어 푸시가 거부됐다(2026-12-17). 창기님이 같은 변경을 직접 올리면
    # 아래 목록은 비고, 그때부터 이 파일도 0건이어야 한다.
    PENDING = {
        (".github/workflows/ci.yml", "SBOM-NO-LOCKFILE"),
        (".github/workflows/ci.yml", "CI-AI-SECRET-SCAN-SKIP"),
    }

    def _files(self, root):
        out = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in self.EXCLUDE_DIRS]
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                rel = os.path.relpath(p, root).replace("\\", "/")
                if any(rel.startswith(pref) for pref in self.EXCLUDE_PREFIXES):
                    continue
                if os.path.splitext(fn)[1].lower() not in self.EXTS and fn != "Dockerfile":
                    continue
                if os.path.getsize(p) > 1_000_000:
                    continue
                out.append(p)
        return sorted(out)

    def test_self_scan_has_no_findings(self):
        from scanner.hybrid_runner import HybridRunner
        from rules.rules_v5 import get_all_rules
        from rules.world_class import get_ultra_engine
        from scanner.hybrid_runner import set_active_rules

        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        from rules import rule_set as rs
        previous = list(rs.RULE_SET)
        set_active_rules(get_all_rules())
        try:
            files = self._files(root)
            assert len(files) > 100, f"스캔 대상 파일이 너무 적다: {len(files)}"
            runner = HybridRunner(enable_l2=False)
            l1_findings, _ = runner.scan_files(files)
            ultra = get_ultra_engine()
            ultra_findings = []
            for fp in files:
                ultra_findings.extend(ultra.scan_file(fp))
        finally:
            set_active_rules(previous)

        rows = [(f["filepath"] if isinstance(f, dict) else f.filepath,
                 f["line"] if isinstance(f, dict) else f.line,
                 f["rule_id"] if isinstance(f, dict) else f.rule_id,
                 f["severity"] if isinstance(f, dict) else f.severity)
                for f in list(l1_findings) + list(ultra_findings)]
        blocking = [r for r in rows if r[3] in ("CRITICAL", "HIGH", "MEDIUM")]

        def rel_of(path: str) -> str:
            """절대경로(CI 러너)든 상대경로든 루트 기준 상대경로로 맞춘다."""
            if os.path.isabs(path):
                return os.path.relpath(path, root).replace("\\", "/")
            return path.replace("\\", "/").lstrip("./")

        blocking = [r for r in blocking if (rel_of(r[0]), r[2]) not in self.PENDING]
        assert not blocking, (
            "자기탐지가 다시 생겼습니다 — 의도된 예시라면 줄 끝에 `# nextsast:ignore` 를, "
            "패턴 표라면 이유를 적어 표시하십시오:\n"
            + "\n".join(f"  {p}:{ln} {rid} ({sev})" for p, ln, rid, sev in sorted(set(blocking))[:20])
        )
