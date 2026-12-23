"""tests/test_perf_cache_workers.py — 주석·정규식 캐시와 `--workers` 파일 샤딩 정합성 시험.

2026-12-23 가속 패치가 지키는 계약:
  · L1 `hybrid_runner.py`: 파일당 주석 줄 집합을 1회만 계산 +
    룰·패턴 `re.compile` 을 모듈 전역 캐시로 전환 → 탐지 결과 동일.
  · Ultra `ultra_rules_engine.py`: 엔진별 패턴 컴파일 캐시 +
    같은 조건(내용·주석 프로파일 동일)에서만 L1 의 non_code 줄 집합 공유.
  · `scan_core(files, workers=N)`: 파일 단위 멀티프로세스 샤딩. 단일 워커,
    그리고 기존 순차 경로(`HybridRunner.scan_files` + Ultra `scan_file` 루프)와
    탐지 결과·순서가 100% 같다.
"""
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner import hybrid_runner as hr  # noqa: E402
from rules import suppression  # noqa: E402


def _write(path: pathlib.Path, text: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return str(path)


def _keys(rows):
    return [(r["filepath"], r["line"], r["rule_id"], r["severity"]) for r in rows]


# ── 1. 정규식 컴파일 캐시 ─────────────────────────────────────────────────────
class TestPatternCompileCache:
    def test_l1_pattern_cache_reuses_compiled_object(self):
        first = hr._compiled_pattern(r"eval\s*\(")
        second = hr._compiled_pattern(r"eval\s*\(")
        assert first is not None
        assert first is second

    def test_invalid_pattern_is_cached_as_none(self):
        assert hr._compiled_pattern("(") is None
        assert "(" in hr._PATTERN_CACHE
        assert hr._compiled_pattern("(") is None

    def test_ultra_engine_pattern_cache_reuses_compiled_object(self):
        from rules.world_class import get_ultra_engine

        eng = get_ultra_engine()
        first = eng._compiled_pattern(r"eval\s*\(")
        second = eng._compiled_pattern(r"eval\s*\(")
        assert first is not None
        assert first is second

    def test_ultra_invalid_pattern_is_cached_as_none(self):
        from rules.world_class import get_ultra_engine

        eng = get_ultra_engine()
        assert eng._compiled_pattern("(") is None
        assert eng._compiled_pattern("(") is None


# ── 2. L1 주석 줄 사전 계산 ──────────────────────────────────────────────────
class TestL1CommentPrecompute:
    def test_analyze_matches_precomputed_non_code(self):
        code = (
            '"""docstring with eval(cmd)"""\n'
            "# eval(cmd)\n"
            "result = eval(cmd)\n"
        )
        l1 = hr.L1Engine()
        computed = [f.to_dict() for f in l1.analyze("a.py", code, "python")]
        precomputed = [f.to_dict() for f in l1.analyze(
            "a.py", code, "python", non_code=suppression.non_code_lines(code, "python"))]
        assert computed == precomputed
        assert any("1-02-CODE-001" in f["rule_id"] for f in computed)
        assert all(f["line"] == 3 for f in computed)

    def test_comment_line_is_skipped_and_code_line_is_reported(self):
        code = "# eval(cmd)\nresult = eval(cmd)\n"
        l1 = hr.L1Engine()
        findings = [f.to_dict() for f in l1.analyze("a.py", code, "python")]
        assert findings
        assert all(f["line"] == 2 for f in findings)


# ── 3. scan_core 정합성 (단일 워커 · 멀티 워커 · 기존 경로) ─────────────────
_PY_TMPL = '''"""Module docstring {i} — eval(cmd) is mentioned here only."""
import os, pickle, subprocess

# subprocess.call(cmd, shell=True) — comment only
def run_{i}(cmd):
    return eval(cmd)

def load_{i}(data):
    return pickle.loads(data)
'''

_JS_TMPL = '''// eval(data) comment only
export function render_{i}(el, data) {{
  el.innerHTML = data;
  return eval(data);
}}
'''

_TS_TMPL = '''// widget {i}
export interface W{i} {{ id: number; }}
export function paint_{i}(el: HTMLElement, html: string) {{
  el.innerHTML = html;
}}
'''

_JSON_TMPL = '{{"page": {i}, "items": [{{"id": "a{i}"}}]}}\n'

_YAML_TMPL = '''# deploy {i}
name: worker-{i}
run: pip install requests
'''


def _make_corpus(tmp_path: pathlib.Path):
    files = []
    for i in range(4):
        files.append(_write(tmp_path / "app" / ("mod_%d.py" % i), _PY_TMPL.format(i=i)))
        files.append(_write(tmp_path / "web" / ("view_%d.js" % i), _JS_TMPL.format(i=i)))
        files.append(_write(tmp_path / "web" / ("comp_%d.ts" % i), _TS_TMPL.format(i=i)))
        files.append(_write(tmp_path / "cfg" / ("data_%d.json" % i), _JSON_TMPL.format(i=i)))
        files.append(_write(tmp_path / "cfg" / ("ci_%d.yml" % i), _YAML_TMPL.format(i=i)))
    return sorted(files)


@pytest.fixture
def full_rules():
    """활성 룰셋을 171개 전체 룰로 바꿨다가 시험 뒤 원복한다."""
    import rules.rule_set as rs
    from rules.rules_v5 import get_all_rules

    previous = list(rs.RULE_SET)
    rs.RULE_SET = get_all_rules()
    try:
        yield rs.RULE_SET
    finally:
        rs.RULE_SET = previous


class TestScanCoreConsistency:
    def test_scan_core_single_matches_legacy_path(self, tmp_path, full_rules):
        from rules.world_class import get_ultra_engine

        files = _make_corpus(tmp_path)
        runner = hr.HybridRunner(enable_l2=False)
        legacy_l1, _ = runner.scan_files(files)
        eng = get_ultra_engine()
        legacy_ultra = []
        for fp in files:
            legacy_ultra.extend(eng.scan_file(fp))

        core_l1, core_ultra = hr.scan_core(files, workers=1)
        assert legacy_l1 == core_l1
        assert legacy_ultra == core_ultra
        assert core_l1 and core_ultra

    def test_workers_four_matches_single_worker(self, tmp_path, full_rules):
        files = _make_corpus(tmp_path)
        l1_one, ultra_one = hr.scan_core(files, workers=1)
        l1_four, ultra_four = hr.scan_core(files, workers=4)

        assert l1_one == l1_four
        assert ultra_one == ultra_four
        assert _keys(l1_one) == _keys(l1_four)
        assert _keys(ultra_one) == _keys(ultra_four)
        assert l1_one and ultra_one

    def test_workers_three_with_l2_matches_single_worker(self, tmp_path, full_rules):
        files = _make_corpus(tmp_path)
        l1_one, ultra_one = hr.scan_core(files, workers=1, enable_l2=True)
        l1_three, ultra_three = hr.scan_core(files, workers=3, enable_l2=True)

        assert l1_one == l1_three
        assert ultra_one == ultra_three

    def test_python_file_non_code_computed_once(self, tmp_path, full_rules, monkeypatch):
        """L1 이 계산한 non_code 를 Ultra 가 같은 파일에서 다시 계산하지 않는다."""
        fp = _write(tmp_path / "app" / "only.py", _PY_TMPL.format(i=0))
        calls = []
        real = suppression.non_code_lines

        def counting(text, language):
            calls.append(language)
            return real(text, language)

        monkeypatch.setattr(suppression, "non_code_lines", counting)
        l1_rows, ultra_rows = hr.scan_core([fp], workers=1)
        assert l1_rows and ultra_rows
        assert calls == ["python"]

    def test_json_file_shares_non_code_when_profiles_match(self, tmp_path, full_rules,
                                                           monkeypatch):
        """L1('iac')과 Ultra('json')는 둘 다 주석 스타일 none — 빈 집합을 공유한다."""
        fp = _write(tmp_path / "cfg" / "only.json", _JSON_TMPL.format(i=0))
        calls = []
        real = suppression.non_code_lines

        def counting(text, language):
            calls.append(language)
            return real(text, language)

        monkeypatch.setattr(suppression, "non_code_lines", counting)
        hr.scan_core([fp], workers=1)
        assert calls == ["iac"]

    def test_yaml_file_not_shared_when_comment_profile_differs(self, tmp_path, full_rules,
                                                              monkeypatch):
        """L1('iac' — 주석 없음)과 Ultra('yaml' — # 주석)은 프로파일이 달라 공유하지 않는다."""
        fp = _write(tmp_path / "cfg" / "ci_0.yml", _YAML_TMPL.format(i=0))
        calls = []
        real = suppression.non_code_lines

        def counting(text, language):
            calls.append(language)
            return real(text, language)

        monkeypatch.setattr(suppression, "non_code_lines", counting)
        hr.scan_core([fp], workers=1)
        assert calls == ["iac", "yaml"]
        assert suppression.comment_profile("iac") != suppression.comment_profile("yaml")

    def test_ultra_scan_text_with_precomputed_non_code_matches_default(self):
        from rules.world_class import get_ultra_engine

        eng = get_ultra_engine()
        code = _PY_TMPL.format(i=1)
        default_rows = eng.scan_text(code, "python", "mod.py")
        shared_rows = eng.scan_text(
            code, "python", "mod.py", non_code=suppression.non_code_lines(code, "python"))
        assert default_rows == shared_rows


# ── 4. CLI `--workers` 옵션 ──────────────────────────────────────────────────
class TestCliWorkersOption:
    def test_scan_help_lists_workers(self):
        res = subprocess.run([sys.executable, "main.py", "scan", "--help"],
                             cwd=str(ROOT), capture_output=True, text=True,
                             encoding="utf-8", errors="replace")
        assert res.returncode == 0
        assert "--workers" in res.stdout

    def test_root_help_lists_workers(self):
        res = subprocess.run([sys.executable, "main.py", "--help"],
                             cwd=str(ROOT), capture_output=True, text=True,
                             encoding="utf-8", errors="replace")
        assert res.returncode == 0
        assert "--workers" in res.stdout

    def test_parser_defaults_and_override(self):
        import main

        parser = main.build_parser()
        assert parser.parse_args(["scan", "--path", "."]).workers == 1
        assert parser.parse_args(["scan", "--path", ".", "--workers", "4"]).workers == 4
        assert parser.parse_args(["--path", ".", "--workers", "2"]).workers == 2
