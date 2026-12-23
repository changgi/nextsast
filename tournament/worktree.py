#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""worktree.py — 후보마다 독립 git worktree 를 만들고 정리한다.

모든 후보는 기준 커밋(base_ref)에서 갈라진 **분리(detached) worktree** 에서 평가된다.
메인 작업 트리는 더럽히지 않았고, 게이트가 어떻게 끝나든 `finally` 에서 자동으로
`git worktree remove --force` + `git worktree prune` 으로 정리한다(실패 후보 포함).

명령은 셸을 거치지 않고 인자 목록(argv)으로만 실행한다.
"""
from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys
from typing import List, Optional, Tuple


class WorktreeError(RuntimeError):
    """worktree 생성·패치 적용·정리 실패."""


def _run_git(cwd: pathlib.Path, args: List[str], timeout: int = 120) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
    )


def repo_toplevel(repo_root: pathlib.Path) -> pathlib.Path:
    res = _run_git(repo_root, ["rev-parse", "--show-toplevel"])
    if res.returncode != 0:
        raise WorktreeError(f"git 저장소가 아니다: {repo_root} — {res.stderr.strip()}")
    return pathlib.Path(res.stdout.strip()).resolve()


def resolve_ref(repo_root: pathlib.Path, ref: str) -> str:
    res = _run_git(repo_root, ["rev-parse", "--verify", f"{ref}^{{commit}}"])
    if res.returncode != 0:
        raise WorktreeError(f"기준 ref 를 풀 수 없다: {ref} — {res.stderr.strip()}")
    return res.stdout.strip()


def create_worktree(repo_root: pathlib.Path, ref: str, dest: pathlib.Path) -> pathlib.Path:
    """기준 ref 에서 분리된 worktree 를 만든다."""
    dest = pathlib.Path(dest).resolve()
    if dest.exists():
        raise WorktreeError(f"worktree 자리가 이미 있다: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    res = _run_git(repo_root, ["worktree", "add", "--detach", "--quiet", str(dest), ref], timeout=300)
    if res.returncode != 0:
        raise WorktreeError(f"worktree 생성 실패({ref}): {res.stderr.strip()}")
    return dest


def remove_worktree(repo_root: pathlib.Path, dest: pathlib.Path) -> Tuple[bool, str]:
    """worktree 를 정리한다. 실패해도 디렉터리를 지우고 prune 한다(남기지 않는다)."""
    dest = pathlib.Path(dest)
    notes: List[str] = []
    ok = True
    if dest.exists():
        res = _run_git(repo_root, ["worktree", "remove", "--force", str(dest)], timeout=300)
        if res.returncode != 0:
            ok = False
            notes.append(f"git worktree remove 실패: {res.stderr.strip()}")
            shutil.rmtree(dest, ignore_errors=True)
    prune = _run_git(repo_root, ["worktree", "prune"])
    if prune.returncode != 0:
        ok = False
        notes.append(f"prune 실패: {prune.stderr.strip()}")
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    if dest.exists():
        ok = False
        notes.append(f"디렉터리가 남았다: {dest}")
    return ok, "; ".join(n for n in notes if n)


def apply_patch(worktree: pathlib.Path, patch_path: pathlib.Path, stage: bool = True) -> None:
    """후보 패치(unified diff)를 worktree 에 적용한다.

    `stage=True` 면 `--index` 로 스테이징까지 해 둔다 — 나중에 승자 브랜치를 만들 때
    패치가 바꾼 것만 커밋되도록(게이트가 남긴 산출물과 섞이지 않게).
    """
    patch_path = pathlib.Path(patch_path)
    if not patch_path.is_file():
        raise WorktreeError(f"패치 파일이 없다: {patch_path}")
    args = ["apply", "--whitespace=nowarn"]
    if stage:
        args.append("--index")
    args.append(str(patch_path.resolve()))
    res = _run_git(worktree, args, timeout=120)
    if res.returncode != 0:
        raise WorktreeError(f"패치 적용 실패({patch_path.name}): {res.stderr.strip()}")


def commit_staged_and_branch(repo_root: pathlib.Path, worktree: pathlib.Path,
                             branch: str, message: str) -> str:
    """후보 worktree 의 스테이징된 패치를 커밋하고 그 커밋을 가리키는 브랜치를 만든다.

    worktree 가 사라져도 브랜치(`winner_branch`)로 승자 패치를 다시 꺼낼 수 있다.
    """
    ident = ["-c", "user.name=NextSAST Tournament", "-c", "user.email=nextsast-tournament@local"]
    res = _run_git(worktree, [*ident, "commit", "--no-verify", "-m", message], timeout=120)
    if res.returncode != 0:
        raise WorktreeError(f"승자 커밋 실패: {res.stderr.strip() or res.stdout.strip()}")
    sha_res = _run_git(worktree, ["rev-parse", "HEAD"])
    if sha_res.returncode != 0:
        raise WorktreeError(f"커밋 SHA 를 읽지 못했다: {sha_res.stderr.strip()}")
    sha = sha_res.stdout.strip()
    br = _run_git(repo_root, ["branch", "-f", branch, sha])
    if br.returncode != 0:
        raise WorktreeError(f"승자 브랜치 생성 실패({branch}): {br.stderr.strip()}")
    return sha


def apply_patch_to_worktree_root(repo_root: pathlib.Path, patch_path: pathlib.Path) -> Tuple[bool, str]:
    """`--apply` — 승자 패치를 메인 작업 트리에 적용한다(커밋하지 않는다)."""
    patch_path = pathlib.Path(patch_path)
    check = _run_git(repo_root, ["apply", "--check", "--whitespace=nowarn", str(patch_path.resolve())])
    if check.returncode != 0:
        return False, f"적용 사전 검사 실패: {check.stderr.strip()}"
    res = _run_git(repo_root, ["apply", "--whitespace=nowarn", str(patch_path.resolve())])
    if res.returncode != 0:
        return False, f"적용 실패: {res.stderr.strip()}"
    return True, "메인 작업 트리에 적용됨(커밋은 별도)"


def list_worktrees(repo_root: pathlib.Path) -> List[str]:
    res = _run_git(repo_root, ["worktree", "list", "--porcelain"])
    if res.returncode != 0:
        return []
    return [ln.split(" ", 1)[1] for ln in res.stdout.splitlines() if ln.startswith("worktree ")]


def python_executable() -> str:
    return sys.executable or "python3"
