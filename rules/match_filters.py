"""
rules/match_filters.py — 룰 정규식이 맞은 뒤 문맥을 한 번 더 보는 필터 (오탐 정리)
=====================================================================================

2026-12-17 전수 스캔(239 저장소)에서 남은 오탐은 대부분 **정규식만으로는 문맥을
알 수 없는** 종류였다. 예:

  * `innerHTML = ""`            — 값이 빈 문자열인 초기화. XSS 가 아니다.
  * `await sleep(200)`          — 대기 함수. 시간지연 SQL 주입이 아니다.
  * `http://iiif.io/...`        — IIIF `@context` 이름공간. 평문 통신이 아니다.
  * `2100000273138`             — 월이 00 인 13자리 문서번호. 주민등록번호가 아니다.
  * `catch (e) {}` 뒤 `console.log(keys.length)` — `key` 부분 문자열만 맞은 것.

그래서 룰마다 `match_filter`(L1 rule dict) / `match_filter=`(UltraRule) 로
필터 이름을 달 수 있게 하고, 엔진(L1·Ultra 공통)이 매칭마다 필터를 부른다.
필터가 `False` 를 돌려주면 그 매칭은 finding 이 아니다.

설계 원칙
---------
* 필터는 **오탐만** 걷어낸다. 같은 룰의 실제 취약 샘플은 그대로 잡혀야 하고,
  그것을 `tests/test_rule_false_positives.py` 가 (오탐 0건 · 탐지 유지) 쌍으로 고정한다.
* 판단에 쓰는 정보는 이미 있는 줄/파일 내용뿐이다(파일 읽기·네트워크 없음).
* 이름으로만 부르므로 룰 파일과 엔진이 서로를 import 하지 않는다.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional

# 필터 → 함수. 함수 시그니처: fn(line, match, ctx) -> bool (True = finding 유지)
FILTERS: Dict[str, Any] = {}


def register(name: str):
    def deco(fn):
        FILTERS[name] = fn
        return fn
    return deco


def names_for(rule: Dict) -> List[str]:
    """L1 룰 dict 에서 필터 이름 목록을 꺼낸다."""
    raw = rule.get("match_filter") or rule.get("match_filters") or []
    if isinstance(raw, str):
        return [raw]
    return list(raw)


def check(names: Iterable[str], line: str, match: Any, ctx: Optional[Dict] = None) -> bool:
    """필터를 차례로 적용. 하나라도 False 면 매칭을 버린다."""
    ctx = ctx or {}
    for name in names:
        fn = FILTERS.get(name)
        if fn is None:            # 오타·미등록 필터는 매칭을 죽이지 않는다
            continue
        if not fn(line, match, ctx):
            return False
    return True


# ══════════════════════════════════════════════════════════════════════════════
# 공용 도우미
# ══════════════════════════════════════════════════════════════════════════════
def _next_lines(ctx: Dict, count: int = 1) -> List[str]:
    """현재 줄 다음의 비어 있지 않은 줄들(최대 count 개)."""
    lines = ctx.get("lines") or []
    idx = ctx.get("idx")
    if idx is None or not lines:
        return []
    out: List[str] = []
    for ln in lines[idx + 1: idx + 1 + count * 3]:
        if ln.strip():
            out.append(ln)
        if len(out) >= count:
            break
    return out


_QUOTES = "\"'`"


def _split_literal(s: str):
    """문자열 리터럴 하나를 (본문, 뒤에 남은 문자열 or None) 으로 나눈다.

    이 줄에서 닫히지 않으면 (본문, None) 을 돌려준다(여러 줄 리터럴).
    """
    q = s[0]
    body = []
    i = 1
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            body.append(s[i:i + 2])
            i += 2
            continue
        if ch == q:
            return "".join(body), s[i + 1:]
        body.append(ch)
        i += 1
    return "".join(body), None


def _value_is_dynamic(expr: str) -> bool:
    """`innerHTML = <expr>` 의 값이 '빈 문자열/정적 리터럴'이면 False, 그 밖은 True."""
    s = expr.strip()
    if not s:
        return False
    if s[0] in _QUOTES:
        if s[0] == "`" and s.startswith("```"):
            return True
        body, rest = _split_literal(s)
        if rest is None:
            return True                      # 여러 줄 리터럴 — 판단 불가, 보수적으로 유지
        if "${" in body or "#{" in body:
            return True                      # 템플릿 보간 = 동적
        if re.match(r"^\s*(?:\+|\.\s*concat\s*\(|\.\s*replace\s*\()", rest):
            return True                      # 문자열 결합/가공
        if re.match(r"^\s*\+", rest):
            return True
        return False                         # 닫힌 정적 상수
    if s[0] == "+":
        return True                          # "" + 값
    return True                              # 변수·표현식·함수 호출


def _inside_quote(line: str, pos: int) -> bool:
    """pos 앞에 있는 따옴표 개수가 홀수면 문자열 안이다(이스케이프 무시, 근사)."""
    head = line[:pos]
    n = 0
    escaped = False
    for ch in head:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch in _QUOTES:
            n += 1
    return n % 2 == 1


# ══════════════════════════════════════════════════════════════════════════════
# ① HTML 출력 (XSS) — KR-GOV-KISA-1-04-XSS-001
# ══════════════════════════════════════════════════════════════════════════════
_HTML_SINK = re.compile(
    r"\.(?:inner|outer)HTML\s*=\s*|document\.write(?:ln)?\s*\(\s*|insertAdjacentHTML\s*\(\s*",
    re.I,
)


def _first_arg_after_comma(s: str) -> str:
    """`insertAdjacentHTML('beforeend', 값)` 의 두 번째 인수(값)만 남긴다."""
    depth = 0
    quote = ""
    for i, ch in enumerate(s):
        if quote:
            if ch == "\\":
                continue
            if ch == quote:
                quote = ""
            continue
        if ch in _QUOTES:
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            return s[i + 1:]
    return s


@register("html_output")
def html_output(line: str, match: Any, ctx: Dict) -> bool:
    """`innerHTML = ""`(초기화)·정적 상수 리터럴은 XSS 가 아니다.

    변수·표현식·템플릿 보간(`${}`)·문자열 결합은 그대로 잡는다.
    값이 다음 줄에 있으면(`$(id).innerHTML =` + 줄바꿈 + `"";`) 그 줄까지 본다.
    """
    m = _HTML_SINK.search(line)
    rhs = line[m.end():] if m else line
    if m and line[m.start():m.end()].lower().startswith("insertadjacenthtml"):
        rhs = _first_arg_after_comma(rhs)      # 첫 인수는 위치 문자열이다
    if not rhs.strip():
        nxt = _next_lines(ctx, 1)
        if not nxt:
            return True
        return _value_is_dynamic(nxt[0])
    return _value_is_dynamic(rhs)


# ══════════════════════════════════════════════════════════════════════════════
# ② 시간지연 SQL 주입 — ULTRA-SQLI-002
# ══════════════════════════════════════════════════════════════════════════════
_SQL_HINT = re.compile(
    r"\b(?:select|insert|update|delete|union|where|having|order\s+by|group\s+by|"
    r"from|procedure|declare|waitfor|execute|exec)\b",
    re.I,
)
_SAFE_SLEEP_OBJ = re.compile(r"(?:\b(?:time|asyncio|threading|gevent|eventlet|trio)\s*\.\s*sleep\s*\(|"
                             r"\bsleep\s*\(\s*\)\s*\})", re.I)


@register("sql_time_delay")
def sql_time_delay(line: str, match: Any, ctx: Dict) -> bool:
    """`sleep(1)`·`Benchmark(` 는 SQL 문맥 안에서만 Blind SQLi 로 본다."""
    text = match.group(0) if hasattr(match, "group") else str(match)
    low = text.lower()
    if low.startswith("waitfor"):            # WAITFOR DELAY 는 SQL 전용 문법
        return True
    start = getattr(match, "start", lambda: 0)()
    if _SAFE_SLEEP_OBJ.search(line[:start + len(text)]):
        return False                          # time.sleep / asyncio.sleep 등
    if _inside_quote(line, start) and _SQL_HINT.search(line):
        return True
    if _SQL_HINT.search(line):
        return True
    if _inside_quote(line, start):
        # SQL 문자열 안이면 최소한 SQL 키워드가 같이 있어야 한다
        return bool(re.search(r"\b(?:and|or|sleep|benchmark)\b", line, re.I)
                    and re.search(r"['\"`;].*\b(?:and|or|where)\b", line, re.I))
    return False


# ══════════════════════════════════════════════════════════════════════════════
# ③ 평문 http — ULTRA-TLS-002
# ══════════════════════════════════════════════════════════════════════════════
# 이름공간·라이선스·표준 식별자 호스트 — 통신 대상이 아니라 문서 메타데이터다.
_NS_HOSTS = (
    "iiif.io", "rightsstatements.org", "creativecommons.org", "w3.org",
    "sitemaps.org", "purl.org", "json-schema.org", "ns.adobe.com", "spdx.org",
    "doi.org", "openarchives.org", "schema.org", "ns.niso.org", "id.loc.gov",
    "www.loc.gov/standards", "xmlns.com", "ns.w3.org",
)
# JSON-LD·XML 메타데이터 키 — 값이 URL 이어도 요청을 보내는 코드가 아니다.
_META_KEYS = (
    "@context", "xmlns", '"license"', '"rights"', '"usageinfo"', '"@id"',
    '"seealso"', '"homepage"', '"related"', '"sameas"', '"identifier"',
    "'license'", "'rights'",
)


@register("http_endpoint")
def http_endpoint(line: str, match: Any, ctx: Dict) -> bool:
    """`http://iiif.io/...` 같은 이름공간·라이선스·식별자 URL 은 평문 통신이 아니다."""
    start = getattr(match, "start", lambda: 0)()
    tail = line[start:]
    m = re.match(r"http://([^/\"'\s,)>`]+)", tail, re.I)
    host = (m.group(1) if m else "").lower()
    if host and any(host == h or host.endswith("." + h) or host.startswith(h) for h in _NS_HOSTS):
        return False
    low = line.lower()
    if any(k in low for k in _META_KEYS):
        return False
    return True


# ══════════════════════════════════════════════════════════════════════════════
# ④ 주민등록번호 — ULTRA-PII-KR-001 (생년월일·성별 자리 형식 검증)
# ══════════════════════════════════════════════════════════════════════════════
@register("kr_rrn")
def kr_rrn(line: str, match: Any, ctx: Dict) -> bool:
    """13자리 숫자가 주민등록번호 형식(월 01~12 · 일 01~31 · 뒷자리 첫 수 1~8)인지 본다.

    `2100000273138`(월 00) 같은 문서번호·바코드, `3003232232323`(월 13)은 걸러진다.
    """
    text = match.group(0) if hasattr(match, "group") else str(match)
    digits = re.sub(r"\D", "", text)
    if len(digits) != 13:
        return True                      # 키워드 패턴(주민등록번호 = "…")은 그대로 둔다
    mm, dd, g = int(digits[2:4]), int(digits[4:6]), digits[6]
    if not 1 <= mm <= 12:
        return False
    if not 1 <= dd <= 31:
        return False
    if g not in "12345678":
        return False
    return True


# ══════════════════════════════════════════════════════════════════════════════
# ⑤ 한국 휴대전화 — ULTRA-PII-KR-004 (구분자는 하이픈·공백만)
# ══════════════════════════════════════════════════════════════════════════════
_PHONE_SHAPE = re.compile(r"^\(?01[016789]\)?[-\s]?\d{3,4}[-\s]?\d{4}$")


@register("kr_mobile")
def kr_mobile(line: str, match: Any, ctx: Dict) -> bool:
    """`010000,3851` 처럼 쉼표로 이어진 숫자열은 전화번호가 아니다."""
    text = match.group(0) if hasattr(match, "group") else str(match)
    return bool(_PHONE_SHAPE.match(text.strip()))


# ══════════════════════════════════════════════════════════════════════════════
# ⑥ 환경변수 참조 — 평문 비밀값(2-05)·로그 노출(LOG-PII)·디버그(6-01) 공통
# ══════════════════════════════════════════════════════════════════════════════
_ENV_REF = re.compile(
    r"""(?:["']\s*(?:\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%|\{\{[^}]*\}\})|"""
    r"""os\.environ|process\.env|getenv\s*\(|\$\{\{\s*secrets\.)""",
)


@register("literal_secret")
def literal_secret(line: str, match: Any, ctx: Dict) -> bool:
    """값이 환경변수·CI 시크릿 참조면 하드코딩이 아니다."""
    text = match.group(0) if hasattr(match, "group") else str(match)
    return not _ENV_REF.search(text)


# ══════════════════════════════════════════════════════════════════════════════
# ⑦ 사용자 입력 경로 — KR-GOV-KISA-1-03-PATH-001
# ══════════════════════════════════════════════════════════════════════════════
_USER_INPUT = re.compile(
    r"(?:request\.(?:args|form|files|values|get_json|json|query|body|params|cookies)|"
    r"req\.(?:query|params|body|files)|"
    r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)|"
    r"\b(?:query_params|url_params|path_params)\b)",
    re.I,
)


@register("user_path")
def user_path(line: str, match: Any, ctx: Dict) -> bool:
    """`open(args.json)`(argparse)는 경로 조작이 아니다 — HTTP 입력이 경로에 닿을 때만."""
    if _USER_INPUT.search(line):
        return True
    # 파일명을 직접 이어 붙이는 형태는 입력 출처가 보이지 않아도 위험하다
    return bool(re.search(r"(?:\.\./|\.\.\\\\|%\s*2e|\.\.%)", line))


def summary() -> Dict[str, List[str]]:
    return {"filters": sorted(FILTERS)}
