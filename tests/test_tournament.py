"""tests/test_tournament.py — 병렬 토너먼트 러너(스코어링·게이트·worktree·러너) 단위·통합 시험.

무거운 전체 게이트(1,500여 테스트·자기탐지)는 실제 파일럿(`scripts/run_tournament.py`)이
돌리고, 여기서는 작은 toy git 저장소와 가짜 게이트 스텁으로 토너먼트 **기계**를 검증한다.
  · 목적함수(오탐 감소율 0.7 + 속도 0.3)·승자 문턱
  · worktree 생성·패치 적용·커밋/브랜치·정리
  · 하드 게이트 오케스트레이션(타임아웃·종료코드·메트릭)
  · 실제 3후보 파일럿과 같은 구조의 E2E(승자 자동 채택·탈락·차점·기준선 유지·--apply)
  · 골든 코퍼스 불변식(TP 100% 재현율)과 후보 패치 적용 가능성
"""
import importlib.util
import json
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tournament import gates as gates_mod  # noqa: E402
from tournament import scoring as scoring_mod  # noqa: E402
from tournament import worktree as wt_mod  # noqa: E402
from tournament.benchmark import load_corpus, run_benchmark  # noqa: E402
from tournament.runner import TournamentRunner, write_report  # noqa: E402
from tournament.selfscan import collect_files  # noqa: E402

CORPUS_PATH = ROOT / "samples" / "tournament" / "golden_corpus.json"
PILOT_SPEC_PATH = ROOT / "tournament" / "pilot_spec.json"


# ══════════════════════════════════════════════════════════════════════════════
# 1. 목적함수 — 오탐 감소율 0.7 + 속도 점수 0.3
# ══════════════════════════════════════════════════════════════════════════════
def _metrics(fp_flagged, scan_ms, recall=1.0, tp_detected=14, tp_total=14, fp_total=12):
    return {"fp_flagged": fp_flagged, "fp_total": fp_total, "scan_ms": scan_ms,
            "recall": recall, "tp_detected": tp_detected, "tp_total": tp_total}


class TestScoring:
    def test_fp_reduction_rate(self):
        assert scoring_mod.fp_reduction(12, 0) == 1.0
        assert scoring_mod.fp_reduction(12, 6) == 0.5
        assert scoring_mod.fp_reduction(12, 12) == 0.0
        assert scoring_mod.fp_reduction(12, 24) == -1.0      # 증가는 −로 자른다
        assert scoring_mod.fp_reduction(0, 0) == 0.0          # 기준선에 오탐이 없으면 변화 없음
        assert scoring_mod.fp_reduction(0, 3) == -1.0         # 새 오탐은 감점

    def test_speed_score(self):
        assert scoring_mod.speed_score(100.0, 50.0) == 0.5
        assert scoring_mod.speed_score(100.0, 150.0) == -0.5
        assert scoring_mod.speed_score(100.0, 100.0) == 0.0
        assert scoring_mod.speed_score(0.0, 10.0) == 0.0
        assert scoring_mod.speed_score(100.0, 0.0) == 1.0
        assert scoring_mod.speed_score(100.0, -5.0) == 1.0    # [−1, 1] 클램프

    def test_weighted_score_07_03(self):
        base = _metrics(fp_flagged=12, scan_ms=20.0)
        good = scoring_mod.score_metrics(_metrics(fp_flagged=0, scan_ms=18.0), base)
        assert good["fp_reduction"] == 1.0
        assert good["speed_score"] == 0.1
        assert good["score"] == pytest.approx(0.7 * 1.0 + 0.3 * 0.1)
        same = scoring_mod.score_metrics(_metrics(fp_flagged=12, scan_ms=20.0), base)
        assert same["score"] == 0.0

    def test_custom_weights_and_partial_override(self):
        base = _metrics(fp_flagged=10, scan_ms=100.0)
        cand = _metrics(fp_flagged=5, scan_ms=80.0)
        default = scoring_mod.score_metrics(cand, base, {"fp_weight": 1.0})
        assert default["score"] == pytest.approx(1.0 * 0.5 + 0.3 * 0.2)
        custom = scoring_mod.score_metrics(cand, base, {"fp_weight": 0.5, "speed_weight": 0.5})
        assert custom["score"] == pytest.approx(0.5 * 0.5 + 0.5 * 0.2)

    def test_select_winner_requires_strict_margin(self):
        cands = [
            {"id": "a", "gates_passed": True, "score": 0.004},
            {"id": "b", "gates_passed": False, "score": 0.9},
        ]
        assert scoring_mod.select_winner(cands, 0.0, 0.005) is None
        cands[0]["score"] = 0.006
        assert scoring_mod.select_winner(cands, 0.0, 0.005)["id"] == "a"
        assert scoring_mod.select_winner([{"id": "c", "gates_passed": True, "score": 0.005}],
                                         0.0, 0.005) is None

    def test_rank_candidates_only_for_eligible(self):
        cands = [
            {"id": "x", "gates_passed": False, "score": None},
            {"id": "y", "gates_passed": True, "score": 0.2},
            {"id": "z", "gates_passed": True, "score": 0.6},
        ]
        scoring_mod.rank_candidates(cands)
        assert [c.get("rank") for c in cands] == [None, 2, 1]


# ══════════════════════════════════════════════════════════════════════════════
# 2. toy git 저장소 헬퍼
# ══════════════════════════════════════════════════════════════════════════════
BENCH_STUB = '''import argparse, json, pathlib, sys
ap = argparse.ArgumentParser()
ap.add_argument("--corpus", required=True)
ap.add_argument("--json", dest="json_out", default="")
ap.add_argument("--rounds", type=int, default=5)
ap.add_argument("--repeats", type=int, default=5)
a = ap.parse_args()
mode = pathlib.Path("mode.txt").read_text(encoding="utf-8").strip()
table = {
    "base": {"tp_detected": 10, "recall": 1.0, "fp_flagged": 5, "scan_ms": 20.0},
    "good": {"tp_detected": 10, "recall": 1.0, "fp_flagged": 1, "scan_ms": 18.0},
    "same": {"tp_detected": 10, "recall": 1.0, "fp_flagged": 5, "scan_ms": 20.0},
    "recall": {"tp_detected": 6, "recall": 0.6, "fp_flagged": 0, "scan_ms": 15.0},
    "selfhit": {"tp_detected": 10, "recall": 1.0, "fp_flagged": 5, "scan_ms": 20.0},
    "pytestfail": {"tp_detected": 10, "recall": 1.0, "fp_flagged": 5, "scan_ms": 20.0},
    "selftestfail": {"tp_detected": 10, "recall": 1.0, "fp_flagged": 5, "scan_ms": 20.0},
}
row = table.get(mode, table["base"])
missed = [] if row["recall"] == 1.0 else ["t1", "t2", "t3", "t4"]
out = {"target_rule": "T-1", "items": 10, "tp_total": 10, "tp_detected": row["tp_detected"],
       "tp_missed": missed, "recall": row["recall"], "fp_total": 5,
       "fp_flagged": row["fp_flagged"], "fp_flagged_ids": [],
       "scan_ms": row["scan_ms"], "rounds": a.rounds, "repeats": a.repeats}
text = json.dumps(out)
if a.json_out:
    pathlib.Path(a.json_out).write_text(text, encoding="utf-8")
print(text)
sys.exit(0)
'''

SELFSCAN_STUB = '''import argparse, json, pathlib, sys
ap = argparse.ArgumentParser()
ap.add_argument("--root", default="")
ap.add_argument("--json", dest="json_out", default="")
a = ap.parse_args()
mode = pathlib.Path("mode.txt").read_text(encoding="utf-8").strip()
blocking = 1 if mode == "selfhit" else 0
out = {"root": a.root, "files_scanned": 1, "total_findings": blocking,
       "blocking_count": blocking, "blocking": [], "passed": blocking == 0}
if a.json_out:
    pathlib.Path(a.json_out).write_text(json.dumps(out), encoding="utf-8")
print(json.dumps(out))
sys.exit(0 if blocking == 0 else 1)
'''

SELFTEST_STUB = '''import pathlib, sys
mode = pathlib.Path("mode.txt").read_text(encoding="utf-8").strip()
sys.exit(1 if mode == "selftestfail" else 0)
'''

PYTEST_STUB = ("import pathlib, sys; "
               "sys.exit(1 if pathlib.Path('mode.txt').read_text(encoding='utf-8').strip() "
               "== 'pytestfail' else 0)")


def _git(cwd, *args, check=True):
    res = subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
        cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if check and res.returncode != 0:
        raise AssertionError(f"git {args} 실패: {res.stderr}")
    return res


def _init_repo(path: pathlib.Path, files: dict) -> pathlib.Path:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init", "-q")
    for rel, text in files.items():
        target = path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    _git(path, "add", "-A")
    _git(path, "commit", "-q", "-m", "init")
    return path


def _patch(rel: str, old_line: str, new_line: str) -> str:
    return (f"diff --git a/{rel} b/{rel}\n--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n"
            f"-{old_line}\n+{new_line}\n")


def _toy_repo(tmp_path: pathlib.Path) -> pathlib.Path:
    files = {
        "mode.txt": "base\n",
        "README.md": "toy\n",
        "tournament/__init__.py": "",
        "tournament/benchmark.py": BENCH_STUB,
        "tournament/selfscan.py": SELFSCAN_STUB,
        "scripts/gate_selftest.py": SELFTEST_STUB,
        "samples/corpus.json": json.dumps({"target_rule": "T-1", "items": [{"id": "x"}]}),
    }
    return _init_repo(tmp_path / "repo", files)


def _toy_spec(tmp_path: pathlib.Path, candidates):
    """candidates: [(id, mode)] — mode 가 '__bad__' 이면 적용되지 않는 패치."""
    patch_dir = tmp_path / "patches"
    patch_dir.mkdir(parents=True, exist_ok=True)
    cands = []
    for cid, mode in candidates:
        pp = patch_dir / f"{cid}.patch"
        if mode == "__bad__":
            pp.write_text(_patch("mode.txt", "notbase", "good"), encoding="utf-8")
        else:
            pp.write_text(_patch("mode.txt", "base", mode), encoding="utf-8")
        cands.append({"id": cid, "description": f"mode {mode}", "patch": str(pp)})
    return {
        "version": 1,
        "name": "toy tournament",
        "base_ref": "HEAD",
        "workers": 4,
        "scoring": {"fp_weight": 0.7, "speed_weight": 0.3, "min_score_delta": 0.005},
        "golden_corpus": {"path": "samples/corpus.json", "rounds": 1, "repeats": 1,
                          "min_recall": 1.0, "timeout": 60},
        "gates": {
            "pytest": {"command": ["{py}", "-c", PYTEST_STUB], "timeout": 30},
            "gate_selftest": {"command": ["{py}", "scripts/gate_selftest.py"], "timeout": 30},
            "self_scan": {"timeout": 30},
        },
        "winner_branch_prefix": "tournament-winner/",
        "candidates": cands,
    }


# ══════════════════════════════════════════════════════════════════════════════
# 3. worktree — 생성·패치·커밋/브랜치·정리
# ══════════════════════════════════════════════════════════════════════════════
class TestWorktree:
    def test_create_apply_remove_worktree(self, tmp_path):
        repo = _init_repo(tmp_path / "repo", {"a.txt": "one\n"})
        wt = wt_mod.create_worktree(repo, "HEAD", tmp_path / "wt1")
        assert (wt / "a.txt").read_text(encoding="utf-8") == "one\n"
        patch = tmp_path / "p.patch"
        patch.write_text(_patch("a.txt", "one", "two"), encoding="utf-8")
        wt_mod.apply_patch(wt, patch)
        assert (wt / "a.txt").read_text(encoding="utf-8") == "two\n"
        assert (repo / "a.txt").read_text(encoding="utf-8") == "one\n"   # 메인 트리는 그대로
        ok, _note = wt_mod.remove_worktree(repo, wt)
        assert ok and not wt.exists()
        assert str(wt.resolve()) not in [str(pathlib.Path(p).resolve()) for p in wt_mod.list_worktrees(repo)]

    def test_apply_bad_patch_raises(self, tmp_path):
        repo = _init_repo(tmp_path / "repo", {"a.txt": "one\n"})
        wt = wt_mod.create_worktree(repo, "HEAD", tmp_path / "wt1")
        try:
            patch = tmp_path / "bad.patch"
            patch.write_text(_patch("a.txt", "nope", "two"), encoding="utf-8")
            with pytest.raises(wt_mod.WorktreeError):
                wt_mod.apply_patch(wt, patch)
            with pytest.raises(wt_mod.WorktreeError):
                wt_mod.apply_patch(wt, tmp_path / "missing.patch")
        finally:
            ok, _ = wt_mod.remove_worktree(repo, wt)
            assert ok

    def test_commit_staged_and_branch_commits_only_the_patch(self, tmp_path):
        repo = _init_repo(tmp_path / "repo", {"a.txt": "one\n"})
        wt = wt_mod.create_worktree(repo, "HEAD", tmp_path / "wt1")
        try:
            patch = tmp_path / "p.patch"
            patch.write_text(_patch("a.txt", "one", "two"), encoding="utf-8")
            wt_mod.apply_patch(wt, patch, stage=True)
            (wt / "junk.txt").write_text("gate artifact\n", encoding="utf-8")  # 게이트가 남긴 산출물
            sha = wt_mod.commit_staged_and_branch(repo, wt, "winner/test", "winner commit")
            assert len(sha) == 40
        finally:
            wt_mod.remove_worktree(repo, wt)

        shown = _git(repo, "show", "winner/test:a.txt")
        assert shown.stdout == "two\n"
        junk = _git(repo, "show", "winner/test:junk.txt", check=False)
        assert junk.returncode != 0          # 산출물은 커밋에 섞이지 않는다
        branch = _git(repo, "branch", "--list", "winner/test")
        assert "winner/test" in branch.stdout
        assert not wt.exists()

    def test_apply_patch_to_worktree_root(self, tmp_path):
        repo = _init_repo(tmp_path / "repo", {"a.txt": "one\n"})
        patch = tmp_path / "p.patch"
        patch.write_text(_patch("a.txt", "one", "two"), encoding="utf-8")
        ok, detail = wt_mod.apply_patch_to_worktree_root(repo, patch)
        assert ok, detail
        assert (repo / "a.txt").read_text(encoding="utf-8") == "two\n"
        again_ok, again_detail = wt_mod.apply_patch_to_worktree_root(repo, patch)
        assert not again_ok and "검사" in again_detail

    def test_repo_errors(self, tmp_path):
        plain = tmp_path / "plain"
        plain.mkdir()
        with pytest.raises(wt_mod.WorktreeError):
            wt_mod.repo_toplevel(plain)
        repo = _init_repo(tmp_path / "repo", {"a.txt": "one\n"})
        with pytest.raises(wt_mod.WorktreeError):
            wt_mod.resolve_ref(repo, "no-such-ref-xyz")


# ══════════════════════════════════════════════════════════════════════════════
# 4. 하드 게이트
# ══════════════════════════════════════════════════════════════════════════════
class TestGates:
    def test_expand_command_replaces_python(self):
        assert gates_mod.expand_command(["{py}", "-m", "x", "{python}"], "/bin/py") == \
            ["/bin/py", "-m", "x", "/bin/py"]
        assert gates_mod.expand_command("{py} -m pytest tests/", "/bin/py") == \
            ["/bin/py", "-m", "pytest", "tests/"]

    def test_run_command_success_and_failure(self, tmp_path):
        ok = gates_mod.run_command([sys.executable, "-c", "print('hi')"], tmp_path, 20)
        assert ok["exit_code"] == 0 and "hi" in ok["output_tail"] and ok["seconds"] >= 0
        bad = gates_mod.run_command([sys.executable, "-c", "import sys; print('no'); sys.exit(3)"],
                                    tmp_path, 20)
        assert bad["exit_code"] == 3 and "no" in bad["output_tail"]

    def test_run_command_timeout(self, tmp_path):
        run = gates_mod.run_command([sys.executable, "-c", "import time; time.sleep(5)"],
                                    tmp_path, 1)
        assert run["timed_out"] is True and run["exit_code"] == -9

    def test_run_command_gate(self, tmp_path):
        g = gates_mod.run_command_gate(
            "pytest", {"command": ["{py}", "-c", "import sys; sys.exit(0)"], "timeout": 20},
            tmp_path, sys.executable)
        assert g["passed"] and g["id"] == "pytest"
        g2 = gates_mod.run_command_gate(
            "pytest", {"command": ["{py}", "-c", "import sys; sys.exit(2)"], "timeout": 20},
            tmp_path, sys.executable)
        assert not g2["passed"] and g2["exit_code"] == 2

    def _fake_pkg_repo(self, tmp_path, mode):
        repo = tmp_path / "fake"
        (repo / "tournament").mkdir(parents=True)
        (repo / "tournament" / "__init__.py").write_text("", encoding="utf-8")
        (repo / "tournament" / "benchmark.py").write_text(BENCH_STUB, encoding="utf-8")
        (repo / "tournament" / "selfscan.py").write_text(SELFSCAN_STUB, encoding="utf-8")
        (repo / "mode.txt").write_text(mode + "\n", encoding="utf-8")
        return repo

    def test_benchmark_gate_pass_and_recall_fail(self, tmp_path):
        repo = self._fake_pkg_repo(tmp_path, "good")
        scratch = tmp_path / "scratch"
        scratch.mkdir()
        cfg = {"path": "samples/corpus.json", "rounds": 2, "repeats": 3, "min_recall": 1.0,
               "timeout": 60}
        gate, metrics = gates_mod.run_benchmark_gate(repo, cfg, sys.executable, scratch)
        assert gate["passed"] is True
        assert metrics["fp_flagged"] == 1 and metrics["scan_ms"] == 18.0
        assert "TP 10/10" in gate["detail"]

        (repo / "mode.txt").write_text("recall\n", encoding="utf-8")
        gate2, metrics2 = gates_mod.run_benchmark_gate(repo, cfg, sys.executable, scratch)
        assert gate2["passed"] is False
        assert metrics2["recall"] == 0.6
        assert "t1" in gate2["detail"]            # 누락 항목이 상세에 남는다

    def test_benchmark_gate_fails_when_output_missing(self, tmp_path):
        repo = self._fake_pkg_repo(tmp_path, "good")
        (repo / "tournament" / "benchmark.py").write_text("import sys; sys.exit(5)\n", encoding="utf-8")
        scratch = tmp_path / "scratch"
        scratch.mkdir()
        gate, metrics = gates_mod.run_benchmark_gate(
            repo, {"path": "samples/corpus.json", "timeout": 60}, sys.executable, scratch)
        assert gate["passed"] is False and metrics is None

    def test_self_scan_gate(self, tmp_path):
        repo = self._fake_pkg_repo(tmp_path, "base")
        scratch = tmp_path / "scratch"
        scratch.mkdir()
        gate = gates_mod.run_self_scan_gate(repo, {"timeout": 60}, sys.executable, scratch)
        assert gate["passed"] is True and gate["blocking_count"] == 0
        (repo / "mode.txt").write_text("selfhit\n", encoding="utf-8")
        gate2 = gates_mod.run_self_scan_gate(repo, {"timeout": 60}, sys.executable, scratch)
        assert gate2["passed"] is False and gate2["blocking_count"] == 1

    def test_run_timing_pass_measures_sequentially(self, tmp_path):
        repo = self._fake_pkg_repo(tmp_path, "good")
        timing = gates_mod.run_timing_pass(
            repo, {"path": "samples/corpus.json", "rounds": 3, "repeats": 4, "timeout": 60},
            sys.executable)
        assert timing is not None
        assert timing["fp_flagged"] == 1 and timing["recall"] == 1.0
        assert timing["rounds"] == 3 and timing["repeats"] == 4
        assert timing["scan_ms"] == 18.0

    def test_evaluate_candidate_gate_subset(self, tmp_path):
        repo = self._fake_pkg_repo(tmp_path, "good")
        spec = {
            "golden_corpus": {"path": "samples/corpus.json", "rounds": 1, "repeats": 1,
                              "min_recall": 1.0, "timeout": 30},
            "gates": {
                "pytest": {"command": ["{py}", "-c", "import sys; sys.exit(0)"], "timeout": 30},
                "gate_selftest": {"command": ["{py}", "-c", "import sys; sys.exit(0)"], "timeout": 30},
                "self_scan": {"timeout": 30},
            },
        }
        res = gates_mod.evaluate_candidate(repo, spec, sys.executable, gate_ids=["golden_tp"])
        assert res["gates_passed"] is True
        assert [g["id"] for g in res["hard_gates"]] == ["golden_tp"]
        full = gates_mod.evaluate_candidate(repo, spec, sys.executable)
        assert [g["id"] for g in full["hard_gates"]] == list(gates_mod.GATE_ORDER)


# ══════════════════════════════════════════════════════════════════════════════
# 5. 러너 E2E (toy 저장소 — 실제 3후보 파일럿과 같은 기계)
# ══════════════════════════════════════════════════════════════════════════════
class TestRunnerEndToEnd:
    def test_three_candidate_tournament_adopts_winner_and_cleans_up(self, tmp_path):
        repo = _toy_repo(tmp_path)
        spec = _toy_spec(tmp_path, [("good", "good"), ("recall", "recall"), ("same", "same")])
        work_root = tmp_path / "work"
        report = TournamentRunner(spec, repo, work_root=work_root).run()

        assert report["status"] == "winner_adopted"
        assert report["winner"]["id"] == "good"
        assert report["winner"]["winner_branch"] == "tournament-winner/good"
        assert len(report["winner"]["winner_sha"]) == 40
        by_id = {c["id"]: c for c in report["candidates"]}
        assert by_id["good"]["selected"] is True and by_id["good"]["rank"] == 1
        assert by_id["good"]["score"] == pytest.approx(0.7 * 0.8 + 0.3 * 0.1, abs=1e-6)

        # 실탐 누락 후보는 하드 게이트(golden_tp)에서 탈락 — 점수 없음
        assert by_id["recall"]["gates_passed"] is False
        assert by_id["recall"]["score"] is None and by_id["recall"]["rank"] is None
        assert any(r.startswith("golden_tp:") for r in by_id["recall"]["elimination_reasons"])

        # 동작 변경 없는 후보는 게이트를 통과하지만 기준선과 같아 차점(비채택)
        assert by_id["same"]["gates_passed"] is True
        assert by_id["same"]["selected"] is False and by_id["same"]["rank"] == 2
        assert by_id["same"]["score"] == 0.0

        # 기준선
        assert report["baseline"]["gates_passed"] is True
        assert report["baseline"]["metrics"]["fp_flagged"] == 5
        assert report["baseline"]["score"] == 0.0
        # 스캔 시간은 병렬 게이트 뒤 순차 재측정으로 채워진다
        assert report["timing"]["mode"] == "sequential_timing_pass"
        assert by_id["good"]["metrics"]["scan_ms_source"] == "sequential_timing_pass"
        assert set(report["timing"]["measured_for"]) == {"baseline", "good", "same"}

        # 승자 브랜치는 패치를 담은 커밋을 가리킨다
        shown = _git(repo, "show", "tournament-winner/good:mode.txt")
        assert shown.stdout == "good\n"
        # 메인 작업 트리는 건드리지 않았고, worktree 는 전부 정리됐다
        assert (repo / "mode.txt").read_text(encoding="utf-8") == "base\n"
        assert report["worktrees"]["cleaned"] is True
        assert list(work_root.iterdir()) == []
        assert len(wt_mod.list_worktrees(repo)) == 1

        # 리포트 파일(JSON·MD)
        out_json = tmp_path / "out" / "tournament_report.json"
        write_report(report, out_json, out_json.with_suffix(".md"))
        parsed = json.loads(out_json.read_text(encoding="utf-8"))
        assert parsed["winner"]["id"] == "good"
        md = out_json.with_suffix(".md").read_text(encoding="utf-8")
        assert "NextSAST 병렬 토너먼트 리포트" in md
        assert "승자 채택" in md and "`good`" in md and "`recall`" in md

    def test_baseline_retained_when_no_candidate_beats_it(self, tmp_path):
        repo = _toy_repo(tmp_path)
        spec = _toy_spec(tmp_path, [("same", "same")])
        report = TournamentRunner(spec, repo, work_root=tmp_path / "work").run()
        assert report["status"] == "baseline_retained"
        assert report["winner"] is None
        cand = report["candidates"][0]
        assert cand["gates_passed"] is True and cand["selected"] is False
        assert cand["score"] == 0.0
        assert report["worktrees"]["cleaned"] is True
        assert len(wt_mod.list_worktrees(repo)) == 1

    def test_patch_apply_failure_eliminates_candidate(self, tmp_path):
        repo = _toy_repo(tmp_path)
        spec = _toy_spec(tmp_path, [("broken", "__bad__"), ("good", "good")])
        report = TournamentRunner(spec, repo, work_root=tmp_path / "work").run()
        by_id = {c["id"]: c for c in report["candidates"]}
        assert report["status"] == "winner_adopted" and report["winner"]["id"] == "good"
        assert by_id["broken"]["applied"] is False
        assert by_id["broken"]["gates_passed"] is False
        assert by_id["broken"]["hard_gates"] == []
        assert by_id["broken"]["elimination_reasons"][0].startswith("patch_apply_failed")
        assert report["worktrees"]["cleaned"] is True
        assert len(wt_mod.list_worktrees(repo)) == 1

    def test_self_scan_and_pytest_gate_eliminate_candidates(self, tmp_path):
        repo = _toy_repo(tmp_path)
        spec = _toy_spec(tmp_path, [("selfhit", "selfhit"), ("pytestfail", "pytestfail"),
                                    ("good", "good")])
        report = TournamentRunner(spec, repo, work_root=tmp_path / "work").run()
        by_id = {c["id"]: c for c in report["candidates"]}
        assert by_id["selfhit"]["gates_passed"] is False
        assert any(r.startswith("self_scan:") for r in by_id["selfhit"]["elimination_reasons"])
        assert by_id["pytestfail"]["gates_passed"] is False
        assert any(r.startswith("pytest:") for r in by_id["pytestfail"]["elimination_reasons"])
        assert report["winner"]["id"] == "good"

    def test_baseline_gates_subset_spec(self, tmp_path):
        repo = _toy_repo(tmp_path)
        spec = _toy_spec(tmp_path, [("good", "good")])
        spec["baseline_gates"] = ["golden_tp"]
        report = TournamentRunner(spec, repo, work_root=tmp_path / "work").run()
        assert report["status"] == "winner_adopted"
        assert [g["id"] for g in report["baseline"]["hard_gates"]] == ["golden_tp"]
        assert [g["id"] for g in report["candidates"][0]["hard_gates"]] == list(gates_mod.GATE_ORDER)

    def test_baseline_gate_failure_stops_tournament(self, tmp_path):
        repo = _toy_repo(tmp_path)
        (repo / "mode.txt").write_text("selftestfail\n", encoding="utf-8")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "break baseline")
        spec = _toy_spec(tmp_path, [("good", "good")])
        report = TournamentRunner(spec, repo, work_root=tmp_path / "work").run()
        assert report["status"] == "baseline_gate_failed"
        assert report["winner"] is None
        assert report["baseline"]["gates_passed"] is False
        assert report["worktrees"]["cleaned"] is True
        assert len(wt_mod.list_worktrees(repo)) == 1

    def test_apply_flag_applies_winner_patch_to_main_tree(self, tmp_path):
        repo = _toy_repo(tmp_path)
        spec = _toy_spec(tmp_path, [("good", "good")])
        report = TournamentRunner(spec, repo, work_root=tmp_path / "work",
                                  apply_winner=True).run()
        assert report["applied_to_worktree"] is True
        assert report["winner"]["applied_to_worktree"] is True
        assert (repo / "mode.txt").read_text(encoding="utf-8") == "good\n"

    def test_keep_worktrees_leaves_them_for_debugging(self, tmp_path):
        repo = _toy_repo(tmp_path)
        spec = _toy_spec(tmp_path, [("good", "good")])
        report = TournamentRunner(spec, repo, work_root=tmp_path / "work",
                                  keep_worktrees=True).run()
        assert report["worktrees"]["cleaned"] is False
        kept = list((tmp_path / "work").iterdir())
        assert kept and (kept[0] / "baseline").is_dir()
        for path in kept:                                  # 테스트 정리(레지스트리 포함)
            wt_mod.remove_worktree(repo, path)


# ══════════════════════════════════════════════════════════════════════════════
# 6. CLI
# ══════════════════════════════════════════════════════════════════════════════
def _load_cli():
    spec = importlib.util.spec_from_file_location(
        "run_tournament_cli", ROOT / "scripts" / "run_tournament.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestCli:
    def test_load_spec_rejects_missing_fields(self, tmp_path):
        cli = _load_cli()
        p = tmp_path / "spec.json"
        p.write_text(json.dumps({"candidates": []}), encoding="utf-8")
        with pytest.raises(ValueError):
            cli.load_spec(p)

    def test_main_runs_tournament_and_require_winner_exit_code(self, tmp_path):
        cli = _load_cli()
        repo = _toy_repo(tmp_path)
        spec_path = tmp_path / "spec.json"
        spec_path.write_text(json.dumps(_toy_spec(tmp_path, [("good", "good"), ("same", "same")]),
                                        ensure_ascii=False), encoding="utf-8")
        out_json = tmp_path / "out" / "tournament_report.json"
        out_md = tmp_path / "out" / "tournament_report.md"
        rc = cli.main(["--spec", str(spec_path), "--repo", str(repo),
                       "--out", str(out_json), "--md", str(out_md),
                       "--work-root", str(tmp_path / "work"), "--require-winner"])
        assert rc == 0
        assert out_json.is_file() and out_md.is_file()
        assert "승자 채택" in out_md.read_text(encoding="utf-8")

        # 승자가 없는 스펙으로 --require-winner → exit 1
        spec_path.write_text(json.dumps(_toy_spec(tmp_path, [("same", "same")]),
                                        ensure_ascii=False), encoding="utf-8")
        rc2 = cli.main(["--spec", str(spec_path), "--repo", str(repo),
                        "--out", str(out_json), "--md", str(out_md),
                        "--work-root", str(tmp_path / "work"), "--require-winner"])
        assert rc2 == 1

    def test_main_missing_spec_returns_2(self, tmp_path):
        cli = _load_cli()
        rc = cli.main(["--spec", str(tmp_path / "nope.json"), "--repo", str(ROOT)])
        assert rc == 2


# ══════════════════════════════════════════════════════════════════════════════
# 7. 골든 코퍼스 · 후보 패치 · 자기탐지 파일 정책
# ══════════════════════════════════════════════════════════════════════════════
class TestGoldenCorpus:
    def test_corpus_shape(self):
        corpus = load_corpus(CORPUS_PATH)
        items = corpus["items"]
        assert len(items) >= 20
        assert corpus["target_rule"] == "CRYPTO-BS-005"
        ids = [i["id"] for i in items]
        assert len(ids) == len(set(ids))
        tp = [i for i in items if i["label"] == "TP"]
        fp = [i for i in items if i["label"] == "FP"]
        assert len(tp) >= 10 and len(fp) >= 10
        assert len(tp) + len(fp) == len(items)
        for item in items:
            for key in ("id", "label", "language", "path", "why", "code"):
                assert item.get(key), (item.get("id"), key)

    def test_benchmark_keeps_tp_recall_100pct(self):
        corpus = load_corpus(CORPUS_PATH)
        res = run_benchmark(corpus, rounds=1, repeats=1)
        assert res["tp_total"] == 14 and res["tp_detected"] == 14
        assert res["recall"] == 1.0 and res["tp_missed"] == []
        assert res["fp_flagged"] == len(res["fp_flagged_ids"]) <= res["fp_total"]
        assert res["scan_ms"] > 0

    def test_load_corpus_rejects_bad_shape(self, tmp_path):
        p = tmp_path / "c.json"
        p.write_text(json.dumps({"items": []}), encoding="utf-8")
        with pytest.raises(ValueError):
            load_corpus(p)
        with pytest.raises(OSError):
            load_corpus(tmp_path / "none.json")

    def test_pilot_spec_has_three_candidates_and_patches_apply(self, tmp_path):
        spec = json.loads(PILOT_SPEC_PATH.read_text(encoding="utf-8"))
        assert len(spec["candidates"]) == 3
        ids = [c["id"] for c in spec["candidates"]]
        assert len(ids) == len(set(ids))
        for cand in spec["candidates"]:
            assert (ROOT / cand["patch"]).is_file(), cand["patch"]

        def patch_files(patch):
            return [line[len("+++ b/"):].strip()
                    for line in patch.read_text(encoding="utf-8").splitlines()
                    if line.startswith("+++ b/")]

        def probe_for(name, contents):
            probe = tmp_path / name
            probe.mkdir(parents=True, exist_ok=True)
            for rel, content in contents.items():
                target = probe / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
            return probe

        def apply_check(patch, cwd, reverse=False):
            cmd = ["git", "apply", "--check"] + (["--reverse"] if reverse else []) + [str(patch)]
            return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True,
                                  encoding="utf-8", errors="replace")

        # 패치가 건드리는 파일을 HEAD 에서 꺼내 둔다.
        head = {}
        for cand in spec["candidates"]:
            for rel in patch_files(ROOT / cand["patch"]):
                if rel not in head:
                    shown = _git(ROOT, "show", f"HEAD:{rel}", check=False)
                    head[rel] = shown.stdout.encode("utf-8") if shown.returncode == 0 else None

        # 승자 패치가 main 에 이미 반영됐다면 HEAD 에 역방향으로 적용해 «기준본»을 되돌린다.
        # (후보 worktree 처럼 아직 반영 전인 트리에서는 기준본이 곧 HEAD 다.)
        baseline = dict(head)
        for cand in spec["candidates"]:
            patch = ROOT / cand["patch"]
            contents = {rel: head[rel] for rel in patch_files(patch) if head.get(rel) is not None}
            probe = probe_for(f"revert-{pathlib.Path(cand['id']).name}", contents)
            if apply_check(patch, probe, reverse=True).returncode != 0:
                continue
            res = subprocess.run(["git", "apply", "--reverse", str(patch)], cwd=str(probe),
                                 capture_output=True, text=True, encoding="utf-8", errors="replace")
            assert res.returncode == 0, f"{cand['id']}: {res.stderr}"
            for rel in contents:
                baseline[rel] = (probe / rel).read_bytes()

        # 모든 후보 패치가 기준본에 적용되는지 확인한다.
        for cand in spec["candidates"]:
            patch = ROOT / cand["patch"]
            contents = {rel: baseline[rel] for rel in patch_files(patch) if baseline.get(rel) is not None}
            probe = probe_for(pathlib.Path(cand["id"]).name, contents)
            res = apply_check(patch, probe)
            assert res.returncode == 0, f"{cand['id']}: {res.stderr}"

        corpus = load_corpus(ROOT / spec["golden_corpus"]["path"])
        assert corpus["target_rule"] == "CRYPTO-BS-005"
        assert spec["golden_corpus"]["min_recall"] == 1.0

    def test_selfscan_collect_files_policy(self, tmp_path):
        (tmp_path / "rules").mkdir()
        (tmp_path / "rules" / "x.py").write_text("x", encoding="utf-8")
        (tmp_path / "samples").mkdir()
        (tmp_path / "samples" / "a.py").write_text("x", encoding="utf-8")
        (tmp_path / "tests").mkdir()
        (tmp_path / "tests" / "t.py").write_text("x", encoding="utf-8")
        (tmp_path / "outputs").mkdir()
        (tmp_path / "outputs" / "r.json").write_text("{}", encoding="utf-8")
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "app.py").write_text("x", encoding="utf-8")
        (tmp_path / "src" / "skip.pyc").write_text("x", encoding="utf-8")
        (tmp_path / "src" / "Dockerfile").write_text("FROM x", encoding="utf-8")
        files = [pathlib.Path(f).relative_to(tmp_path).as_posix() for f in collect_files(tmp_path)]
        assert files == ["src/Dockerfile", "src/app.py"]
