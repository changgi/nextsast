"""rules/suppression.py — 주석·docstring 안의 매칭을 빼고, 사람이 남긴 '봐주기' 표시를 읽는다
=====================================================================================

2026-12-17 5차(171룰) 재스캔에서 `nextsast` 자기탐지 484건을 파일·줄 단위로 열어 보니 두 가지가
드러났다.

  ① **룰 설명을 적은 주석·docstring 이 취약 코드로 잡혔다.**
     L1 엔진은 `#` 로 시작하는 줄을 건너뛰지만 **Ultra 엔진은 그러지 않았다**. 그래서
     `# Math.random() 은 애니메이션용` 같은 주석, 모듈 docstring 의 `CreateRemoteThread` 설명,
     `"Event 8 - ..."` 같은 문서 문자열이 CRITICAL 로 올라왔다. 주석은 실행되지 않는다.
  ② **스캐너가 자기 룰·패치 예시 문자열을 코드에 들고 있다.**
     `(r"eval\\s*\\(", "코드 실행", "CRITICAL"),` 같은 **탐지 패턴 표**와
     `"vuln": 'cursor.execute(f"...")'` 같은 **수정 예시**는 취약 코드가 아니라 데이터다.
     이것은 줄 단위로 지울 수 없고, 사람이 "이 줄은 의도된 예시"라고 남길 수 있어야 한다.

그래서 이 모듈은 두 가지를 제공한다.

  · `non_code_lines(text, language)` — 주석 줄과 (Python) 모듈/클래스/함수 docstring 의 줄 번호.
    두 엔진(L1·Ultra)이 같은 기준으로 건너뛴다.
  · `line_ignores(line, rule_id)` · `file_ignores(text, rule_id)` — 소스에 남긴 표시.

표시 문법 (SAST 도구 공통 관례)
  ```python
  x = os.system(cmd)                      # nextsast:ignore
  PATTERN = r"eval\\s*\\("                 # nextsast:ignore KR-GOV-KISA-1-02-CODE-001
  ```
  ```python
  # nextsast:ignore-file — 취약 예제 카탈로그(스캐너 지식베이스)
  ```
  * `nextsast:ignore`            → **그 줄**의 모든 finding 을 버린다.
  * `nextsast:ignore RULE, ...`  → 그 줄에서 **적힌 룰만** 버린다(쉼표 구분, 대소문자 무시).
  * `nextsast:ignore-file`       → **파일 전체**. 머리 20줄 안에 있어야 한다(문자열 속 문구가
    파일 전체를 조용히 끄지 못하게). 뒤에 룰 ID 를 적으면 그 룰만 끈다.
  * 표시 뒤에 이유를 적으면 그대로 남는다: `# nextsast:ignore — AWS 공식 예시 키`.

원칙
  * 표시가 없으면 **아무것도 버리지 않는다**. 감도를 낮추는 기본값은 없다.
  * 판단 근거는 파일 내용뿐이다(파일 읽기·네트워크 없음).
"""
from __future__ import annotations

import ast
import re
from typing import Dict, Iterable, List, Optional, Set

# ── 표시(마커) ────────────────────────────────────────────────────────────────
# `nextsast:ignore` 뒤에 `-file` 이 오면 파일 단위, 그 밖에는 줄 단위.
_MARKER = re.compile(r"nextsast\s*:\s*ignore(-file)?\b([^\n]*)", re.I)
# 이유를 적을 때 쓰는 구분자 — 뒤는 룰 목록이 아니라 설명으로 본다.
_REASON = re.compile(r"\s*(?:—|--|::|\(|:)\s*", re.I)
_RULE_ID = re.compile(r"\b(?:ULTRA|KR-GOV-KISA|VIBE|MCP|CI|SBOM|AI|RELIABILITY|GRAPHQL|PREDICT|"
                      r"NONTECHTEAM|SAAS|AGENT|SKILL)-[A-Za-z0-9][\w-]*\b", re.I)
FILE_MARKER_WINDOW = 20      # 파일 표시는 머리 20줄까지만 인정한다


def _parse_marker(fragment: str) -> Optional[Set[str]]:
    """`ignore` 뒤 조각 → 룰 ID 집합. 빈 집합이면 '모든 룰'."""
    ids = set(m.group(0).upper() for m in _RULE_ID.finditer(fragment or ""))
    return ids


def line_ignores(line: str, rule_id: str) -> bool:
    """이 줄에 붙은 표시가 `rule_id` 를 봐주는가."""
    m = _MARKER.search(line or "")
    if not m:
        return False
    if m.group(1):                     # `ignore-file` 은 줄 단위 표시가 아니다
        return False
    ids = _parse_marker(m.group(2))
    return not ids or rule_id.upper() in ids


def file_ignores(text: str, rule_id: str) -> bool:
    """파일 머리에 붙은 `ignore-file` 표시가 `rule_id` 를 봐주는가."""
    if not text:
        return False
    for ln in text.splitlines()[:FILE_MARKER_WINDOW]:
        m = _MARKER.search(ln)
        if not m or not m.group(1):
            continue
        ids = _parse_marker(m.group(2))
        if not ids or rule_id.upper() in ids:
            return True
    return False


def marker_is_file_level(line: str) -> bool:
    """그 줄이 `ignore-file` 표시인가(진단·시험용)."""
    m = _MARKER.search(line or "")
    return bool(m and m.group(1))


# ── 주석 위치 ─────────────────────────────────────────────────────────────────
_LINE_COMMENT = {
    "python": "#", "ruby": "#", "shell": "#", "bash": "#", "yaml": "#", "yml": "#",
    "dockerfile": "#", "iac": "#", "text": None, "graphql": "#", "toml": "#",
}
_HASH_COMMENT_LANGS = {"python", "ruby", "shell", "bash", "yaml", "yml", "dockerfile", "graphql", "toml"}
_SLASH_COMMENT_LANGS = {"javascript", "typescript", "java", "c", "cpp", "csharp", "go", "rust",
                        "kotlin", "swift", "scala", "php"}
_QUOTES = "\"'`"


def _normalize(language: str) -> str:
    return (language or "").lower().strip()


def comment_profile(language: str) -> tuple:
    """`non_code_lines` 결과를 좌우하는 언어 프로파일 — (주석 스타일, 파이썬 docstring 여부).

    L1·Ultra 엔진이 같은 파일의 non_code 줄 집합을 공유해도 되는지 판단할 때 쓴다.
    스타일과 docstring 여부가 같으면 `non_code_lines(text, lang)` 는 어느 언어 이름이든
    같은 결과를 낸다.
    """
    lang = _normalize(language)
    if lang in _HASH_COMMENT_LANGS:
        style = "hash"
    elif lang in _SLASH_COMMENT_LANGS:
        style = "slash"
    else:
        style = "none"
    return style, lang == "python"


def comment_start(line: str, language: str) -> Optional[int]:
    """줄 안에서 주석이 시작하는 위치(0-based). 없으면 None.

    문자열 리터럴 안의 `#`·`//` 는 주석이 아니다 — 따옴표를 세어 판단한다.
    """
    lang = _normalize(language)
    hash_comment = lang in _HASH_COMMENT_LANGS
    slash_comment = lang in _SLASH_COMMENT_LANGS
    if not hash_comment and not slash_comment:
        return None
    quote = ""
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in _QUOTES:
            quote = ch
            i += 1
            continue
        if hash_comment and ch == "#":
            return i
        if slash_comment and ch == "/" and i + 1 < n and line[i + 1] == "/":
            # `http://` 안의 `//` 는 주석이 아니다(앞이 `:` 면 건너뛴다)
            if line[i - 1:i] != ":":
                return i
            i += 2
            continue
        if slash_comment and ch == "/" and i + 1 < n and line[i + 1] == "*":
            return i
        i += 1
    return None


def is_comment_only(line: str, language: str) -> bool:
    """줄 전체가 주석인가(`# ...`, `// ...`)."""
    stripped = (line or "").strip()
    if not stripped:
        return False
    lang = _normalize(language)
    if lang in _HASH_COMMENT_LANGS and stripped.startswith("#"):
        return True
    if lang in _SLASH_COMMENT_LANGS and (stripped.startswith("//") or stripped.startswith("*")
                                         or stripped.startswith("/*")):
        return True
    return False


# ── docstring (Python) ────────────────────────────────────────────────────────
def _python_docstring_lines(text: str) -> Set[int]:
    """모듈·클래스·함수의 docstring 이 차지하는 줄 번호(1-based)."""
    out: Set[int] = set()
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return out
    nodes: List[ast.AST] = [tree]
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            nodes.append(node)
    for node in nodes:
        body = getattr(node, "body", None)
        if not body:
            continue
        first = body[0]
        if isinstance(first, ast.Expr) and isinstance(getattr(first, "value", None), ast.Constant) \
                and isinstance(first.value.value, str):
            start = getattr(first, "lineno", 0)
            end = getattr(first, "end_lineno", start)
            out.update(range(start, end + 1))
    return out


def non_code_lines(text: str, language: str) -> Set[int]:
    """실행되지 않는 줄(주석·docstring)의 1-based 줄 번호.

    두 엔진이 같은 기준을 쓰도록 여기 한 곳에서만 정의한다. 비용은 파일 한 번 훑는 정도이고,
    Python docstring 은 `ast` 로 정확히 잡는다(여러 줄짜리 포함).
    """
    lang = _normalize(language)
    out: Set[int] = set()
    for i, line in enumerate((text or "").splitlines(), 1):
        if is_comment_only(line, lang):
            out.add(i)
    if lang == "python":
        out |= _python_docstring_lines(text or "")
    return out


def match_in_comment(line: str, column: int, language: str) -> bool:
    """줄 안 `column` 위치의 매칭이 주석 부분에 있는가."""
    start = comment_start(line, language)
    return start is not None and column >= start


def summary() -> Dict[str, object]:
    return {
        "markers": ["nextsast:ignore", "nextsast:ignore RULE-ID,...", "nextsast:ignore-file"],
        "file_marker_window": FILE_MARKER_WINDOW,
        "comment_languages": sorted(_HASH_COMMENT_LANGS | _SLASH_COMMENT_LANGS),
    }
