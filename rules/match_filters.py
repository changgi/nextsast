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
# 필터 → 심각도 훅. fn(line, match, ctx) -> str | None (None = 룰의 기본 심각도)
SEVERITY_HOOKS: Dict[str, Any] = {}


def register(name: str):
    def deco(fn):
        FILTERS[name] = fn
        return fn
    return deco


def register_severity(name: str):
    """같은 이름의 필터에 심각도 결정 훅을 붙인다(매칭은 유지, 심각도만 문맥으로)."""
    def deco(fn):
        SEVERITY_HOOKS[name] = fn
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


def severity_for(names: Iterable[str], line: str, match: Any,
                 ctx: Optional[Dict] = None) -> Optional[str]:
    """문맥상 심각도를 바꿔야 하면 그 값을, 아니면 None(룰 기본값)을 돌려준다."""
    ctx = ctx or {}
    for name in names:
        fn = SEVERITY_HOOKS.get(name)
        if fn is None:
            continue
        out = fn(line, match, ctx)
        if out:
            return out
    return None


# ══════════════════════════════════════════════════════════════════════════════
# 공용 도우미
# ══════════════════════════════════════════════════════════════════════════════
def _next_lines(ctx: Dict, count: int = 1) -> List[str]:
    """현재 줄 다음의 비어 있지 않은 줄들(최대 count 개)."""
    lines, idx = _ctx_lines(ctx)
    if idx is None or not lines:
        return []
    out: List[str] = []
    for ln in lines[idx + 1: idx + 1 + count * 3]:
        if ln.strip():
            out.append(ln)
        if len(out) >= count:
            break
    return out


def _ctx_lines(ctx: Dict) -> tuple:
    """(lines, idx) — L1 은 lines/idx 를, Ultra 는 text/pos 를 준다. 둘 다 받는다."""
    lines = ctx.get("lines")
    idx = ctx.get("idx")
    if lines is None and ctx.get("text") is not None:
        lines = ctx["text"].splitlines()
        pos = ctx.get("line")
        idx = (pos - 1) if isinstance(pos, int) and pos > 0 else None
    return (lines or []), idx


def _prev_lines(ctx: Dict, count: int = 4) -> List[str]:
    """현재 줄 앞의 비어 있지 않은 줄들(가까운 것부터, 최대 count 개)."""
    lines, idx = _ctx_lines(ctx)
    if idx is None or not lines:
        return []
    out: List[str] = []
    for ln in reversed(lines[max(0, idx - count * 3): idx]):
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

# 살균(escape·sanitize) 래퍼를 거친 값 — 이미 이스케이프된 HTML 이라 XSS 로 세지 않는다.
# 사람이 붙인 이름에 의존하는 보수적 목록이므로, 이름을 넓힐 때는 회귀 시험의
# (오탐 0건 · 실제 탐지 유지) 쌍을 함께 늘린다.
#
# `trustedHtml(...)` 은 **여기 없다** — 2026-12-17 확인 결과 그 함수는 이스케이프가 아니고
# `createHTML: (html) => html` 로 문자열을 **그대로** 돌려주는 Trusted Types 정책이다
# (agentic-web·reading-desk `runtime/trusted-types.js`). 값을 이스케이프하지 않으므로
# `el.innerHTML = trustedHtml(userHtml)` 는 진정한 XSS 다(창기님 결정 (b), 2026-12-17).
_SANITIZER_CALL = re.compile(
    r"^(?:[\w$]+(?:\.[\w$]+)*\.)?(?:"
    r"escapeHtml|escapeHTML|escape_html|escHtml|esc_html|"
    r"htmlEscape|htmlEncode|html_encode|"
    r"sanitizeHtml|sanitizeHTML|sanitize_html|sanitizeNode|sanitize_node|"
    r"sanitize|cleanHtml|clean_html"
    r")\s*\(",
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
    """`innerHTML = ""`(초기화)·정적 상수 리터럴·살균 래퍼 통과값은 XSS 가 아니다.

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
        return _value_is_openly_dynamic(nxt[0])
    return _value_is_openly_dynamic(rhs)


def _value_is_openly_dynamic(expr: str) -> bool:
    """살균 래퍼를 거친 값은 XSS 로 세지 않고, 그 밖은 _value_is_dynamic 판단을 따른다."""
    if _SANITIZER_CALL.match(expr.strip()):
        return False
    return _value_is_dynamic(expr)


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
    start = _rel_start(match, ctx)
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
    """`http://iiif.io/...` 같은 이름공간·라이선스·식별자 URL 은 평문 통신이 아니다.

    2026-12-17 5차 자기탐지에서 세 가지가 더 드러났다(전수에도 같은 몫이 있다).
      · `{http://maven.apache.org/POM/4.0.0}dependency` — XML 이름공간(QName)
      · `homepage="http://w3af.org"` — 도구 메타데이터
      · `print(f"  주소 : http://{host}:{port}")` — 콘솔에 보여 주는 주소
    셋 다 **요청을 보내는 코드**가 아니다.
    """
    start = _rel_start(match, ctx)
    tail = line[start:]
    m = re.match(r"http://([^/\"'\s,)>`]+)", tail, re.I)
    host = (m.group(1) if m else "").lower()
    if host and any(host == h or host.endswith("." + h) or host.startswith(h) for h in _NS_HOSTS):
        return False
    low = line.lower()
    if any(k in low for k in _META_KEYS):
        return False
    if _META_KW.search(line):                  # homepage="…"·docs_url="…" 같은 메타 인자
        return False
    if line[:start].rstrip().endswith("{") and "}" in tail[:80]:
        return False                           # XML QName `{http://…}dependency`
    if _SHOW_TEXT.search(line):                # 콘솔·도움말·로그로 보여 주는 주소
        return False
    if "{" in host:                            # `http://{host}:{port}` — 템플릿
        return False
    if re.search(r"[\\\[\]]", tail[:80]):
        return False                           # `r"http://\\S+"` — 추출용 정규식
    return True


# 메타데이터 인자·표시용 출력 — 통신이 아니다.
_META_KW = re.compile(r"\b(?:homepage|website|docs?_url|documentation|repository|source_url|"
                      r"issue_url|license_url|reference|icon|logo)\s*=", re.I)
_SHOW_TEXT = re.compile(r"(?:^|\b)(?:print|console\.(?:log|info|warn)|logger\.\w+|echo|printf)\s*\(", re.I)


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
    """값이 환경변수·CI 시크릿 참조거나 **문서용 자리표시자**면 하드코딩이 아니다.

    2026-12-17 5차 자기탐지: `export VT_API_KEY='your_key'` 같은 **설정 안내문**과
    `AKIAIOSFODNN7EXAMPLE`(AWS 공식 예시)가 CRITICAL 로 올라왔다. 값을 바꾸라는
    안내문은 유출된 비밀이 아니다.
    """
    text = match.group(0) if hasattr(match, "group") else str(match)
    if _ENV_REF.search(text):
        return False
    return not _PLACEHOLDER_VALUE.search(text)


# 문서·예시용 자리표시자 — 이 값으로는 어떤 서비스에도 로그인할 수 없다.
_PLACEHOLDER_VALUE = re.compile(
    r"""(?:["'][^"']*(?:your|YOUR)[- _]?(?:key|token|secret|api)|"""
    r"""<[^>]{2,}>|\b(?:changeme|placeholder|dummy|fake|redacted|example)\b|AKIAIOSFODNN7EXAMPLE|"""
    r"""\b(?:your[_-]?(?:key|token|secret|api[_-]?key)|YOUR_[A-Z_]+)\b|"""
    r"""sk-abc123|x{6,}|\*{6,})""",
    re.I,
)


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


# ══════════════════════════════════════════════════════════════════════════════
# ⑧ 난수 사용 문맥 — KR-GOV-KISA-2-09-RAND-001 · ULTRA-CRYPTO-006
# ══════════════════════════════════════════════════════════════════════════════
# 보안 난수가 필요한 자리(인증·예약·토큰) — 여기서만 HIGH 로 남긴다.
_SEC_RAND_CTX = re.compile(
    r"(?:예약|booking|reserv|token|nonce|otp|one[_-]?time|session|"
    r"password|passwd|secret|api[_-]?key|auth|invit|coupon|voucher|ticket|"
    r"captcha|verif|인증|발급|cert|license|crypto|getrandomvalues|uuid|\bcode\b)",
    re.I,
)
# 선언 줄만 난수 문맥 창에 넣는다 — 옆 함수의 키워드를 주워 오지 않게.
_DECL_LINE = re.compile(r"^\s*(?:export\s+)?(?:async\s+)?(?:def|function|const|let|var|class)\b", re.I)


@register("rand_security_context")
def rand_security_context(line: str, match: Any, ctx: Dict) -> bool:
    """매칭은 유지하고, **심각도만** 문맥으로 가른다(_severity_rand 참조)."""
    return True


@register_severity("rand_security_context")
def _severity_rand(line: str, match: Any, ctx: Dict) -> Optional[str]:
    """예약코드·토큰·인증 자리의 난수는 HIGH, 애니메이션·시드·섞기용은 LOW.

    2026-12-17 실측: `Math.random()` 208건 중 대부분이 UI 지터·셔플·
    `random.Random(seed)`(재현 가능한 샘플 생성)였고, 보안 난수 자리는 소수였다.

    값이 만드는 줄에는 키워드가 없고 **함수·변수 이름**에 있는 경우가 많아 앞줄을 보되,
    아무 줄이나 보면 옆 함수의 `session`·`verify` 를 주워 온다. 그래서 앞줄 중
    **선언 줄**(`def`·`function`·`const`·`let`·`var`·`class`)만 창에 넣는다.
    """
    text = match.group(0) if hasattr(match, "group") else str(match)
    decl = [ln for ln in _prev_lines(ctx, 4) if _DECL_LINE.search(ln)]
    window = [text, line] + decl
    return "HIGH" if any(_SEC_RAND_CTX.search(w) for w in window) else "LOW"


# ══════════════════════════════════════════════════════════════════════════════
# ⑨ TOCTOU — ULTRA-BL-002 (검사-후-실행 파일 패턴)
# ══════════════════════════════════════════════════════════════════════════════
_BIZ_STATE = re.compile(r"balance|stock|재고|잔액|결제|payment|inventory", re.I)
_WRITE_OPEN = re.compile(r"open\s*\([^)\n]*['\"][wax]", re.I)
_DESTRUCTIVE = re.compile(
    r"(?:unlink|remove|chmod|chown|rename|replace|rmtree|makedirs|mkdir|copy2?|move)\s*\(", re.I)
_SECRET_PATH = re.compile(
    r"(?:\btmp\b|/tmp|tempfile|\buploads?\b|\block(?:file)?\b|\.pid\b|\bsecret|\btoken|session)", re.I)


@register("toctou_fs")
def toctou_fs(line: str, match: Any, ctx: Dict) -> bool:
    """`os.path.exists(...)` 뒤 `open(` 는 TOCTOU 이지만, 읽기·빌드 스크립트는 위험이 아니다.

    2026-12-17 실측 78건 대부분이 빌드·렌더 스크립트의 `if os.path.exists(...)` 였다.
    잔액·재고 같은 비즈니스 상태의 검사-후-변경, 임시·업로드·비밀 경로에 **쓰기**하는
    경우만 남긴다.
    """
    text = match.group(0) if hasattr(match, "group") else str(match)
    window = "\n".join([text, line] + _next_lines(ctx, 2))
    if _BIZ_STATE.search(window):
        return True
    writes = bool(_WRITE_OPEN.search(window))
    danger = bool(_DESTRUCTIVE.search(window))
    sensitive = bool(_SECRET_PATH.search(window))
    return bool(sensitive and (writes or danger))


# ══════════════════════════════════════════════════════════════════════════════
# 파일 단위 도우미 — 아래 필터들은 한 줄로는 알 수 없는 '파일 전체' 사실을 본다
# ══════════════════════════════════════════════════════════════════════════════
def _rel_start(match: Any, ctx: Dict) -> int:
    """매칭 시작 위치를 **줄 기준**으로 돌려준다.

    L1 은 줄마다 정규식을 돌려 위치가 이미 줄 기준이지만, Ultra 는 파일 전문에
    `finditer` 를 걸어 위치가 파일 기준이다. 문맥 필터가 `line[:start]` 를 쓸 때
    두 엔진의 기준이 어긋나면 필터가 조용히 틀린 판단을 한다
    (2026-12-17 5차: `{http://maven.apache.org/...}` 이름공간이 계속 잡힌 원인).
    """
    pos = getattr(match, "start", lambda: 0)()
    base = ctx.get("line_start")
    return max(0, pos - base) if isinstance(base, int) else pos


def _file_lines(ctx: Dict) -> List[str]:
    return _ctx_lines(ctx)[0]


def _file_has(ctx: Dict, pattern: str) -> bool:
    lines = _file_lines(ctx)
    if not lines:
        return False
    rx = re.compile(pattern, re.I)
    return any(rx.search(ln) for ln in lines)


def _first_in_file(ctx: Dict, pattern: str) -> bool:
    """이 파일에서 `pattern` 이 처음 걸린 줄이면 True.

    "무엇이 몇 개 있느냐"가 아니라 "이 파일에 있다/없다"가 판단 기준인 룰
    (MCP 도구 등록·CI 스텝·배포 job)에서 파일당 1건으로 접는 데 쓴다.
    """
    lines, idx = _ctx_lines(ctx)
    if not lines:
        return True
    if idx is None:
        return True
    rx = re.compile(pattern, re.I)
    for j, ln in enumerate(lines):
        if rx.search(ln):
            return j == idx
    return True


def _path(ctx: Dict) -> str:
    return (ctx.get("filepath") or "").replace("\\", "/")


# ══════════════════════════════════════════════════════════════════════════════
# ⑩ 의존성 잠금 파일 — SBOM-LICENSE-CONFLICT
# ══════════════════════════════════════════════════════════════════════════════
# 잠금 파일의 `"license": "LGPL-3.0"` 는 **우리 코드의 라이선스**가 아니라
# 의존성 1개마다 적힌 메타데이터다. 여기서 충돌을 세면 의존성 수만큼 finding 이 나온다.
# (2026-12-17 파일럿: 43건 전부 lockfile 의존성 줄)
_LOCKFILE = re.compile(
    r"(?:^|/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|"
    r"bun\.lockb|composer\.lock|Cargo\.lock|poetry\.lock|Pipfile\.lock|go\.sum|"
    r"Gemfile\.lock|packages\.lock\.json|mix\.lock|pubspec\.lock)$",
    re.I,
)
_LICENSE_DECL = r"['\"]license['\"]\s*:|^\s*license\s*="


@register("dependency_manifest")
def dependency_manifest(line: str, match: Any, ctx: Dict) -> bool:
    """라이선스 충돌은 **우리가 선언한** 라이선스 자리에서만 본다(잠금 파일 제외, 파일당 1건)."""
    if _LOCKFILE.search(_path(ctx)):
        return False
    return _first_in_file(ctx, _LICENSE_DECL)


# ══════════════════════════════════════════════════════════════════════════════
# ⑪ MCP 감사 로그 — MCP-NO-AUDIT-LOG
# ══════════════════════════════════════════════════════════════════════════════
_AUDIT_IMPL = re.compile(
    r"(?:audit[_-]?log|log[_-]?audit|appendAudit|writeAudit|auditRecord|"
    r"auditTrail|\baudit\s*\(|감사\s*로그)",
    re.I,
)


@register("mcp_audit_log")
def mcp_audit_log(line: str, match: Any, ctx: Dict) -> bool:
    """MCP 서버가 도구 등록마다 1건씩 나오던 것을 파일 단위 신호로 접는다.

    * 파일 어딘가에 감사 로그 호출이 있으면 도구별 finding 을 만들지 않는다.
    * 없으면 **첫 도구 등록 줄에서 1건**만 남긴다(34개 도구 → 서버 1건).
    """
    if _file_has(ctx, _AUDIT_IMPL.pattern):
        return False
    return _first_in_file(ctx, r"@?mcp\.tool|server\.tool")


# ══════════════════════════════════════════════════════════════════════════════
# ⑫ CI 시크릿 스캔 — CI-AI-SECRET-SCAN-SKIP
# ══════════════════════════════════════════════════════════════════════════════
# `steps:(?![\s\S]{0,500}gitleaks)` 는 L1 이 **줄 단위**로 매칭하므로 앞을 볼 수 없다.
# 그래서 `steps:` 가 있는 모든 워크플로가 걸렸다(2026-12-17 파일럿 26건 = steps: 줄 수).
_SECRET_SCAN_STEP = re.compile(
    r"gitleaks|trufflehog|detect-secrets|detect_secrets|git-secrets|talisman|"
    r"secret[ _-]?scann?er?|시크릿\s*스캔",
    re.I,
)


@register("ci_secret_scan")
def ci_secret_scan(line: str, match: Any, ctx: Dict) -> bool:
    """워크플로 파일 **어딘가**에 시크릿 스캔 단계가 있으면 통과, 없으면 파일당 1건."""
    lines = _file_lines(ctx)
    if lines and any(_SECRET_SCAN_STEP.search(ln) for ln in lines):
        return False
    return _first_in_file(ctx, r"^\s*(?:-\s+)?steps:\s*$")


# ══════════════════════════════════════════════════════════════════════════════
# ⑬ 서버 종료 — RELIABILITY-NO-GRACEFUL-SHUTDOWN
# ══════════════════════════════════════════════════════════════════════════════
_SERVER_BOOT = re.compile(
    r"\.listen\s*\(|createServer\s*\(|new\s+(?:Fastify|Koa|Hono)\s*\(|express\s*\(\s*\)",
    re.I,
)


@register("server_process")
def server_process(line: str, match: Any, ctx: Dict) -> bool:
    """서버를 띄우지 않는 CLI 스크립트의 `process.exit(1)` 는 정상 종료다.

    2026-12-17 파일럿: `scripts/seed.ts`·`ci-*.mjs` 의 `process.exit(1)` 6건.
    `app.run(` (python) 패턴은 이 필터를 달지 않는다.
    """
    if not _file_has(ctx, _SERVER_BOOT.pattern):
        return False
    if re.search(r"\.close\s*\(", line):      # `server.close(() => process.exit(0))`
        return False
    return _first_in_file(ctx, r"process\.exit\s*\(\s*[01]\s*\)")


# ══════════════════════════════════════════════════════════════════════════════
# ⑭ 배포 롤백 — RELIABILITY-DEPLOY-NO-ROLLBACK
# ══════════════════════════════════════════════════════════════════════════════
_ROLLBACK = re.compile(
    r"rollback|rollout\s+undo|--rollback|previous[_-]?deploy|revert",
    re.I,
)


@register("deploy_rollback")
def deploy_rollback(line: str, match: Any, ctx: Dict) -> bool:
    """워크플로 파일에 롤백 경로가 있으면 통과, 없으면 배포 파일당 1건."""
    if _file_has(ctx, _ROLLBACK.pattern):
        return False
    return _first_in_file(ctx, r"^\s*deploy:|\bkubectl\s+apply\b")


# ══════════════════════════════════════════════════════════════════════════════
# ⑮ 의존성 잠금 — SBOM-NO-LOCKFILE
# ══════════════════════════════════════════════════════════════════════════════
_CI_INSTALL_PATH = re.compile(
    r"(?:^|/)(?:\.github/workflows/|Dockerfile|requirements[^/]*\.txt$|/ci/)",
    re.I,
)


@register("ci_unpinned_install")
def ci_unpinned_install(line: str, match: Any, ctx: Dict) -> bool:
    """`pip install X` 는 CI·Dockerfile·requirements 안에서만, 파일당 1건."""
    if not _CI_INSTALL_PATH.search(_path(ctx)):
        return False
    return _first_in_file(ctx, r"pip\s+install")


# ══════════════════════════════════════════════════════════════════════════════
# ⑯ 의존성 목록 — KR-GOV-KISA-6-01-SBOM
# ══════════════════════════════════════════════════════════════════════════════
_MANIFEST_FILE = re.compile(
    r"(?:^|/)(?:requirements[^/]*\.txt|package\.json|pom\.xml|build\.gradle[^/]*)$",
    re.I,
)


@register("self_manifest")
def self_manifest(line: str, match: Any, ctx: Dict) -> bool:
    """`package.json` 이라는 **파일 이름 언급**(워크플로 경로 필터·단계 이름)은 공급망 신호가 아니다."""
    if not _MANIFEST_FILE.search(_path(ctx)):
        return False
    return _first_in_file(ctx, r"requirements\.txt|package\.json|pom\.xml|build\.gradle")


# ══════════════════════════════════════════════════════════════════════════════
# ⑰ 약한 해시 사용 문맥 — KR-GOV-KISA-2-01-CRYPTO-WEAK (심각도만)
# ══════════════════════════════════════════════════════════════════════════════
_SEC_HASH_CTX = re.compile(
    r"password|passwd|비밀번호|token|signature|서명|integrity|hmac|cert|인증|verify|"
    r"secret|salt|비밀|전자서명",
    re.I,
)


@register("weak_hash_context")
def weak_hash_context(line: str, match: Any, ctx: Dict) -> bool:
    """매칭은 유지하고 심각도만 문맥으로 가른다(_severity_weak_hash 참조)."""
    return True


@register_severity("weak_hash_context")
def _severity_weak_hash(line: str, match: Any, ctx: Dict) -> Optional[str]:
    """`hashlib.sha1(slug)` 같이 **식별자·중복제거**용 해시는 LOW, 인증·서명·무결성 자리는 HIGH."""
    decl = [ln for ln in _prev_lines(ctx, 2) if _DECL_LINE.search(ln)]
    window = [line] + decl
    return "HIGH" if any(_SEC_HASH_CTX.search(w) for w in window) else "LOW"


# ══════════════════════════════════════════════════════════════════════════════
# ⑱ 자격증명 유출 — SKILL-CRED-STEAL
# ══════════════════════════════════════════════════════════════════════════════
_CRED_READ = re.compile(
    r"(?:readFile|readFileSync|read_text|\.read\s*\(|open\s*\(|cat\s+|copyFile|getItem)", re.I)
_CRED_EGRESS = re.compile(
    r"(?:fetch\s*\(|axios|https?\.request|requests\.(?:post|put)|urlopen|smtplib|"
    r"send_mail|upload|\bnc\s)", re.I)


@register("cred_egress")
def cred_egress(line: str, match: Any, ctx: Dict) -> bool:
    """자격증명 **파일을 읽고** 가까운 줄에서 밖으로 보낼 때만 탈취다.

    * 같은 줄에 전송 호출이 있으면 유지(한 줄짜리 탈취 코드).
    * 읽기만 있는 줄에서, 다음 3줄 안에 전송 호출이 있으면 유지(읽고-보내기).
    * 그 밖(설정에서 키를 읽어 정상 API 에 Bearer 로 붙이는 줄)은 탈취가 아니다.
    """
    if _CRED_EGRESS.search(line):
        return True
    if not _CRED_READ.search(line):
        return False
    return any(_CRED_EGRESS.search(ln) for ln in _next_lines(ctx, 3))


# ══════════════════════════════════════════════════════════════════════════════
# ⑲ 라우트 인증 — VIBE-AUTH-MISSING
# ══════════════════════════════════════════════════════════════════════════════
# "이 라우트에 인증이 없다"는 **한 줄로 알 수 없다**(핸들러 본문·미들웨어 목록을 봐야 한다).
# 2026-12-17 전수(239저장소) 171룰 측정에서 `app.get('/x', (req, res) =>` 한 줄이
# CRITICAL 533건으로 나왔다. 핸들러 주변을 보고 판단하되, 판단이 서지 않으면 파일당 1건만 남긴다.
_AUTH_TOKEN = re.compile(
    r"(?:\bauth\w*|\bjwt\b|\bsession\b|requireAuth|authenticate|authorize|isAdmin|"
    r"ensureLoggedIn|login_required|\bcurrent_user\b|currentUser|getCurrentUser|getUser|"
    r"get_current_user|Depends\s*\(|api[_-]?key|\bbearer\b|verifyToken|checkAuth|"
    r"req\.user|request\.user|\bgate\b|\bsign\s*-?\s*in\b)",
    re.I,
)
_ROUTE_LINE = re.compile(
    r"(?:app|router|apiRouter|server|fastify|route)\s*\.\s*(?:get|post|put|patch|delete)\s*\("
    r"|@(?:app|router|bp|blueprint)\s*\.\s*(?:route|get|post|put|patch|delete)\s*\(",
    re.I,
)


# 공개가 정상인 경로 — 인증이 없는 것이 결함이 아니다.
_PUBLIC_PATH = re.compile(
    r"""["'`]/?(?:api/)?(?:v\d+/)?(?:healthz?|health/?check|ping|metrics|status|version|favicon\.ico|"""
    r"""robots\.txt|sitemap\.xml|manifest\.json|index\.html)?["'`]\s*[,)]"""
    r"""|["'`]/["'`]\s*[,)]""",
    re.I,
)


@register("route_auth")
def route_auth(line: str, match: Any, ctx: Dict) -> bool:
    """라우트 줄·핸들러 앞뒤 12줄 안에 인증 근거가 있으면 세지 않는다.

    판단 근거가 없으면 **파일당 1건**만 남긴다(라우트 40개 → 1건). 라우트별 인증 여부는
    파일 전체·다중 파일 흐름을 보는 L2/에이전트 몫이다(5차 후보).
    """
    if _AUTH_TOKEN.search(line):
        return False
    if _PUBLIC_PATH.search(line):        # /health·/ping·/metrics·/ — 공개 엔드포인트
        return False
    lines, idx = _ctx_lines(ctx)
    if not lines or idx is None:
        return True
    for ln in lines[idx + 1: idx + 13]:
        if _AUTH_TOKEN.search(ln):
            return False
        if _ROUTE_LINE.search(ln):      # 다음 라우트가 시작되면 이 핸들러는 끝났다
            break
    return _first_in_file(ctx, _ROUTE_LINE.pattern)


# ══════════════════════════════════════════════════════════════════════════════
# ⑳ CSRF 보호 — KR-GOV-KISA-3-04-CSRF
# ══════════════════════════════════════════════════════════════════════════════
_CSRF_TOKEN = re.compile(r"(?:csrf|xsrf|samesite|doublecsrftoken|csurf)", re.I)


@register("csrf_guard")
def csrf_guard(line: str, match: Any, ctx: Dict) -> bool:
    """파일 어디에도 CSRF 방어가 없을 때, POST 라우트 파일당 1건."""
    if _CSRF_TOKEN.search(line):
        return False
    if _file_has(ctx, _CSRF_TOKEN.pattern):
        return False
    return _first_in_file(ctx, r"\b(?:app|router)\s*\.\s*post\s*\(")


# ══════════════════════════════════════════════════════════════════════════════
# ㉑ LLM 호출 제한 — AI-LLM04-MODEL-DOS
# ══════════════════════════════════════════════════════════════════════════════
_LLM_LIMIT = re.compile(r"(?:max_tokens|max_output_tokens|maxTokens|timeout|signal\s*:)", re.I)


@register("llm_limit")
def llm_limit(line: str, match: Any, ctx: Dict) -> bool:
    """`create({` 의 인자는 여러 줄에 걸친다 — 다음 8줄까지 제한 설정을 찾아본다."""
    if _LLM_LIMIT.search(line):
        return False
    return not any(_LLM_LIMIT.search(ln) for ln in _next_lines(ctx, 8))


# ══════════════════════════════════════════════════════════════════════════════
# ㉒ 쿠키 보안 속성 — ULTRA-SESS-001
# ══════════════════════════════════════════════════════════════════════════════
_COOKIE_SINK = re.compile(
    r"(?:set_cookie\s*\(|document\.cookie\s*=|res\.cookie\s*\(|\bcookies?\.set\s*\(|Set-Cookie\s*:)",
    re.I,
)
_COOKIE_SECURE = re.compile(r"secure|https_only|httpsonly", re.I)
_COOKIE_HTTPONLY = re.compile(r"httponly", re.I)
_COOKIE_SAMESITE = re.compile(r"samesite", re.I)


@register("cookie_attrs")
def cookie_attrs(line: str, match: Any, ctx: Dict) -> bool:
    """쿠키를 **쓰는 줄**에서만 보고, 세 속성이 모두 보이면 통과시킨다.

    5차 자기탐지(2026-12-17)에서 `cookie.*(?!.*SameSite)` 가 `Cookies`, `Login Data`
    같은 **브라우저 아티팩트 이름**과 `cookie` 파라미터를 전부 잡았다(세션 탈취 아님).
    이제 싱크(쓰기 호출)를 먼저 요구하고, 속성은 같은 줄 + 다음 4줄(옵션 딕셔너리가
    여러 줄인 경우)에서 찾는다.
    """
    text = match.group(0) if hasattr(match, "group") else str(match)
    if not _COOKIE_SINK.search(text):
        return False
    window = " ".join([line] + _next_lines(ctx, 4))
    have = (bool(_COOKIE_SECURE.search(window))
            and bool(_COOKIE_HTTPONLY.search(window))
            and bool(_COOKIE_SAMESITE.search(window)))
    return not have


# ══════════════════════════════════════════════════════════════════════════════
# ㉓ 오류 상세 노출 — KR-GOV-KISA-4-01-ERROR-INFO (파일 단위 문맥)
# ══════════════════════════════════════════════════════════════════════════════
_HTTP_SURFACE = re.compile(
    r"@(?:app|router|bp|api|blueprint)\.(?:route|get|post|put|patch|delete|websocket)\b"
    r"|\b(?:app|router|server|fastify|blueprint)\s*\.\s*(?:get|post|put|patch|delete)\s*\("
    r"|\bres\s*\.\s*(?:status|json|send)\s*\("
    r"|\b(?:HttpResponse|JsonResponse|JSONResponse|StreamingResponse|APIRouter)\b"
    r"|\bfrom\s+fastapi\b|\bfrom\s+flask\b",
    re.I,
)


@register("http_error_response")
def http_error_response(line: str, match: Any, ctx: Dict) -> bool:
    """`return str(e)` 는 **HTTP 응답을 만드는 파일**에서만 정보 노출이다.

    KISA-4-01 은 "응답에 오류 상세가 실리는 것"을 본다. CLI 수집기·리포터가 콘솔이나
    HTML 리포트로 예외를 보여 주는 것은 진단에 필요하고 클라이언트에게 새는 것이 아니다
    (2026-12-17 5차: 이 룰 228건 중 186건이 HTTP API 파일 한 곳).

    반대로 `console.error(..., req)` 처럼 **요청·응답 객체를 통째로 찍는 줄**은
    파일 종류와 무관하게 그대로 잡는다(그 줄 자체가 노출이다).
    """
    text = match.group(0) if hasattr(match, "group") else line
    if re.search(r"\breturn\b", text) or text.strip().startswith("except"):
        return _file_has(ctx, _HTTP_SURFACE.pattern)
    return True


# ══════════════════════════════════════════════════════════════════════════════
# ㉔ 매개변수화된 SQL — ULTRA-GOV-003 (파라미터 쿼리는 주입이 아니다)
# ══════════════════════════════════════════════════════════════════════════════
_SQL_PLACEHOLDER = re.compile(r"(?:\?|%s|%d|:\w+|\$\d+)", re.I)


@register("param_sql")
def param_sql(line: str, match: Any, ctx: Dict) -> bool:
    """`WHERE cve_id=?` 처럼 바인딩 자리를 쓰는 쿼리는 문자열 결합이 아니다.

    2026-12-17 5차 자기탐지: `"SELECT * FROM vex_records WHERE cve_id=? AND project=?"`
    가 "기록 접근권한 미검증" CRITICAL 로 올라왔다(전부 바인딩, 주입 없음).
    """
    text = line                      # `=?(?!…)` 는 `?` 앞에서 끝난다 — 줄 전체를 본다
    if not _SQL_PLACEHOLDER.search(text):
        return True
    # 결합 연산자가 같은 줄에 있으면 여전히 주입 위험이다
    return bool(re.search(r"(?:\+|\|\||\.format\s*\(|f\"|f')", text))


# ══════════════════════════════════════════════════════════════════════════════
# ㉕ 로그 개인정보 — KR-GOV-KISA-LOG-PII-001 ("있음/없음" 신고는 로그 노출이 아니다)
# ══════════════════════════════════════════════════════════════════════════════
_PRESENCE_ONLY = re.compile(
    r"\bif\s+[^,\n]*\b(?:password|passwd|token|secret|api_?key|key)\b[^,\n]*\selse\b",
    re.I,
)


@register("log_pii")
def log_pii(line: str, match: Any, ctx: Dict) -> bool:
    """비밀 **값**이 찍히는 줄만 남긴다 — 상태 신고·설정 안내문은 로그 노출이 아니다.

    * `'있음' if api_key else '없음'` — 존재 여부 신고
    * `"ANTHROPIC_API_KEY 없음 — .env 를 확인하세요"` — **설정 안내문**
    """
    if _PRESENCE_ONLY.search(line):
        return False
    return not _CONFIG_HINT.search(line)


_CONFIG_HINT = re.compile(
    r"(?:없음|미설정|설정하세요|확인하세요|비어 ?있|not set|missing|not configured|"
    r"please (?:set|configure)|required)",
    re.I,
)


# ══════════════════════════════════════════════════════════════════════════════
# ㉖ XML 파서 — ULTRA-FW-004 (표준 라이브러리 ElementTree 는 외부 엔티티를 확장하지 않는다)
# ══════════════════════════════════════════════════════════════════════════════
_XML_STDLIB = re.compile(r"(?:from|import)\s+xml\.etree", re.I)
_XML_UNSAFE = re.compile(r"\b(?:lxml|defusedxml|xml\.dom\.minidom|xml\.sax)", re.I)


@register("xml_parser")
def xml_parser(line: str, match: Any, ctx: Dict) -> bool:
    """`ET.parse(...)` 가 **표준 라이브러리 ElementTree** 면 XXE 가 아니다(Python 3 기본 동작).

    lxml·minidom·sax 는 엔티티 확장 설정에 따라 위험하므로 그대로 잡는다.
    """
    text = "\n".join(_file_lines(ctx))
    if not _XML_STDLIB.search(text):
        return True
    return bool(_XML_UNSAFE.search(text))


# ══════════════════════════════════════════════════════════════════════════════
# ㉗ 결재 라우트 — ULTRA-GOV-004 (`def approve(` 함수 정의는 CSRF 결재 엔드포인트가 아니다)
# ══════════════════════════════════════════════════════════════════════════════
_ROUTE_DECORATOR = re.compile(
    r"@(?:app|router|bp|blueprint)\.(?:route|post|put|patch)|@(?:PostMapping|RequestMapping)|"
    r"\b(?:app|router)\s*\.\s*post\s*\(",
    re.I,
)


@register("approval_route")
def approval_route(line: str, match: Any, ctx: Dict) -> bool:
    """`def approve(` 는 앞 5줄에 라우트 선언이 있을 때만 결재 엔드포인트로 본다."""
    text = (match.group(0) if hasattr(match, "group") else "") or ""
    if not re.match(r"\s*(?:async\s+)?def\s+(?:approve|reject)", text):
        return True
    return any(_ROUTE_DECORATOR.search(ln) for ln in _prev_lines(ctx, 5))


# ══════════════════════════════════════════════════════════════════════════════
# ㉘ WebSocket Origin — ULTRA-WEB-005 (핸들러가 Origin 을 검사하면 통과)
# ══════════════════════════════════════════════════════════════════════════════
_WS_ORIGIN_CHECK = re.compile(
    r"(?:headers?[^\n]{0,20}origin|\borigin\b\s*(?:==|!=|\bin\b)|allow_origins|allowed_origins|"
    r"check_origin|origin_ok|ALLOWED_ORIGINS|cswebsocket|Sec-WebSocket-Origin)",
    re.I,
)


@register("ws_origin")
def ws_origin(line: str, match: Any, ctx: Dict) -> bool:
    """핸들러(라우트 선언~ +30줄)에 Origin 검사가 있으면 CWE-346 이 아니다."""
    lines, idx = _ctx_lines(ctx)
    if not lines or idx is None:
        return True
    window = lines[idx: idx + 30] + _prev_lines(ctx, 6)
    return not any(_WS_ORIGIN_CHECK.search(ln) for ln in window)


# ══════════════════════════════════════════════════════════════════════════════
# ㉙ 요청 제한 — ULTRA-API-001 (라우트마다가 아니라 파일 단위 신호)
# ══════════════════════════════════════════════════════════════════════════════
_RATE_LIMIT = re.compile(
    r"rate[_-]?limit|ratelimit|RateLimiter|slowapi|limiter|throttl|express-rate-limit|"
    r"@limit|Bucket4j|tooManyRequests",
    re.I,
)


@register("rate_limit_file")
def rate_limit_file(line: str, match: Any, ctx: Dict) -> bool:
    """파일에 제한 설정이 어디에도 없을 때만, **첫 라우트 줄에서 1건**.

    라우트가 40개면 40건이 나오던 자리다(2026-12-17 6차 전수: ULTRA-API-001 9건 → 몇 건).
    """
    lines = _file_lines(ctx)
    if lines and any(_RATE_LIMIT.search(ln) for ln in lines):
        return False
    return _first_in_file(ctx, r"@app\.route|router\.(?:get|post|put|delete)\s*\(|@GetMapping")


# ══════════════════════════════════════════════════════════════════════════════
# ㉚ GraphQL 배치 — ULTRA-WEB-007 (설정 배열은 배치 공격이 아니다)
# ══════════════════════════════════════════════════════════════════════════════
_GRAPHQL_TRACE = re.compile(r"__typename|\bgraphql\b|operationName|\bmutation\s*[({]|\bquery\s+\w+\s*\(", re.I)


@register("graphql_batch")
def graphql_batch(line: str, match: Any, ctx: Dict) -> bool:
    """`[{query: '혼인'}, {query: '임명'}]` 같은 설정 배열을 배치 공격으로 세지 않는다."""
    text = (match.group(0) if hasattr(match, "group") else "") or ""
    blob = text + "\n" + "\n".join(_file_lines(ctx)[:80])
    return bool(_GRAPHQL_TRACE.search(blob))


# ══════════════════════════════════════════════════════════════════════════════
# ㉛ 의료정보 전송 — ULTRA-MED-KR-001 (이름만으로 판정하지 않는다)
# ══════════════════════════════════════════════════════════════════════════════
_TRANSPORT_CALL = re.compile(
    r"requests\.(?:post|put|patch)|\bsession\.(?:post|put)|\.send\s*\(|fetch\s*\(|"
    r"axios|urlopen|http\.request|http://|https://",
    re.I,
)


@register("medical_transport")
def medical_transport(line: str, match: Any, ctx: Dict) -> bool:
    """`diagnosis =` 는 **전송 동작**이 줄·다음 3줄에 있을 때만 평문 전송이다."""
    window = [line] + _next_lines(ctx, 3)
    return any(_TRANSPORT_CALL.search(w) for w in window)


# ══════════════════════════════════════════════════════════════════════════════
# ㉜ Boneh–Shoup 암호 오용 P0 (CRYPTO-BS-001~006) — 경로 allowlist + 문맥 필터
# ══════════════════════════════════════════════════════════════════════════════
# 테스트·문서 경로는 룰 레벨에서도 건너뛴다(조직 스캔은 이미 테스트 경로를 빼지만,
# CLI 로 저장소를 통째로 돌릴 때 픽스처·문서의 «설명용» 코드가 소음이 된다).
# examples/·samples/ 는 실제 실행 코드라 남긴다(2026-12-17 창기님 결정 — org 스캔 정책).
_BS_SKIP_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__|specs?|docs?)(?:/|$)"
    r"|(?:^|/)(?:test_[^/]*|[^/]*_test\.[A-Za-z0-9]+|[^/]*\.(?:test|spec)\.[cm]?[jt]sx?)$"
    r"|\.(?:md|rst|txt)$",
    re.I,
)


@register("crypto_bs_scope")
def crypto_bs_scope(line: str, match: Any, ctx: Dict) -> bool:
    """테스트·문서 경로의 «설명용» 코드는 CRYPTO-BS 룰로 세지 않는다."""
    p = _path(ctx)
    return not (p and _BS_SKIP_PATH.search(p))


_BS_COMMENT_LINE = re.compile(r"^\s*(?://|#|/\*|\*|--|;)")


def _bs_code_lines(ctx: Dict) -> List[str]:
    """파일의 «코드» 줄 — 주석 줄은 문맥 판단(«HMAC 이 있나», «password 가 있나»)에 넣지 않는다."""
    return [ln for ln in _file_lines(ctx) if ln.strip() and not _BS_COMMENT_LINE.match(ln)]


def _bs_file_code_has(ctx: Dict, pattern: str) -> bool:
    rx = re.compile(pattern, re.I)
    return any(rx.search(ln) for ln in _bs_code_lines(ctx))


# ── CRYPTO-BS-002: 하드코딩 키·IV·nonce ───────────────────────────────────────
_BS_PLACEHOLDER = re.compile(
    r"(?:your[-_]?|change[-_]?me|replace[-_]?me|placeholder|example|sample|dummy|"
    r"fake|todo|redacted|xxxx|\.\.\.|\bhere\b)",
    re.I,
)
_BS_ENV_ANY = re.compile(
    r"(?:\$\{|#\{|\{\{|process\.env|os\.environ|getenv|import\.meta\.env|secrets\.)", re.I)


@register("crypto_bs_hardcoded_key")
def crypto_bs_hardcoded_key(line: str, match: Any, ctx: Dict) -> bool:
    """문자열 리터럴이 «키·IV» 자리라도 환경변수 참조·자리표시자·보간값이면 하드코딩이 아니다."""
    text = match.group(0) if hasattr(match, "group") else str(match)
    if _ENV_REF.search(line) or _ENV_REF.search(text):
        return False
    if _PLACEHOLDER_VALUE.search(text) or _BS_PLACEHOLDER.search(text):
        return False
    if _BS_ENV_ANY.search(line):
        return False
    return True


# ── CRYPTO-BS-003: 인증 없는 암호화(무결성 누락) ───────────────────────────────
_BS_AUTH_PRESENT = re.compile(
    r"(?:createHmac|hmac\.new|hmac\.digest|HmacSHA|HMAC|authTag|getAuthTag|setAuthTag|"
    r"\bGCM\b|CipherMode\.GCM|modes\.GCM|MODE_GCM|Poly1305|ChaCha20[_-]?Poly1305|"
    r"\bAEAD\b|encrypt[_-]?then[_-]?mac|EncryptAndAuthenticate|EVP_AEAD)",
    re.I,
)


@register("crypto_bs_unauthenticated_encryption")
def crypto_bs_unauthenticated_encryption(line: str, match: Any, ctx: Dict) -> bool:
    """같은 파일에 HMAC·GCM·EtM(인증) 근거가 있으면 «인증 없는 암호화»가 아니다.

    * Node 의 deprecated `createCipher(` 는 인증과 무관하게 항상 취약하다(키 유도도 MD5).
    * 파일 전체를 보는 근사다 — HMAC 이 다른 파일에 있는 Encrypt-then-MAC 구성은 못 본다
      (파일럿 리포트의 한계 항목).
    """
    text = match.group(0) if hasattr(match, "group") else str(match)
    if re.search(r"\bcreateCipher\s*\(", text):
        return True
    return not _bs_file_code_has(ctx, _BS_AUTH_PRESENT.pattern)


# ── CRYPTO-BS-004: 취약 비밀번호 해시 ──────────────────────────────────────────
_BS_PASSWORD_CTX = re.compile(
    r"password|passwd|\bpwd\b|passphrase|비밀번호|비번|credential|login|sign[_-]?in|"
    r"log[_-]?in|auth(?:enticat|oriz)?|회원|계정|\bpw\b",
    re.I,
)
_BS_AUTH_FILENAME = re.compile(r"(?:pass|passwd|auth|login|credential)", re.I)


@register("crypto_bs_weak_password_hash")
def crypto_bs_weak_password_hash(line: str, match: Any, ctx: Dict) -> bool:
    """MD5/SHA-1 이 **비밀번호 문맥**에서 쓰일 때만 취약 비밀번호 해시로 본다.

    파일 체크섬·중복제거용 해시(주변에 password·auth 가 없음)는 기존 약한 해시 룰이
    LOW 로 다루고, 이 룰은 보고하지 않는다.
    """
    window = [line]
    lines, idx = _ctx_lines(ctx)
    if lines and idx is not None:
        window += [ln for ln in lines[max(0, idx - 4): idx + 3]
                   if not _BS_COMMENT_LINE.match(ln)]
    window += [ln for ln in _prev_lines(ctx, 3) if _DECL_LINE.search(ln)]
    if any(_BS_PASSWORD_CTX.search(w) for w in window):
        return True
    base = _path(ctx).rsplit("/", 1)[-1]
    return bool(base and _BS_AUTH_FILENAME.search(base))


# ── CRYPTO-BS-005: 비밀 의존 비암호 난수 ───────────────────────────────────────
# 2026-12-23 토너먼트 후보 precision-boundaries — 경계 단어 오탐을 좁힌다.
#   · \btoken → 「token 단독·token_*」만. tokenCount 같은 복합 변수는 제외하고
#     PascalCase 클래스 이름(TokenService)은 유지한다.
#   · secret·code·ticket·license·cert·reset·reserv·verif 는 «비밀 문맥 합성어»일 때만.
_BS_SECRET_RAND_CTX = re.compile(
    r"(?:\btoken(?=$|[^A-Za-z0-9])|(?-i:\bToken(?=[A-Z]))|\bnonce|"
    r"\biv\b|\bsalt\b|\botp\b|\bsecret(?=$|[^A-Za-z0-9])|\bsession|\bcsrf\b|password|passwd|"
    r"(?:api|secret|private|public|aes|encryption|decryption|hmac|signing|master|cipher|crypto)[_-]?key\b|"
    r"\bauth\b|\bauth(?:enticat|oriz)\w*|invit|\bcoupon\b|\bvoucher\b|"
    r"\bticket\s*[_-]?(?:id|code|no|number)\b|captcha|인증|발급|"
    r"\bcertificate\b|\blicense[_-]?key\b|\breset\s*[_-]?(?:code|token|link|key|pin)\b|\bmfa\b|\b2fa\b|"
    r"(?:otp|verification|verify|auth|reset|invite|confirm|sms|email|backup|recovery|mfa|2fa|one[_-]?time|security|access|activation)[_-]?code\b|"
    r"예약|\bbooking\b|\breservation\w*|\bverify\b|\bverification\b)",
    re.I,
)
# `iv` 는 암호 IV 와 «상태 변수 iv(interval·independent variable)» 가 같은 이름이다 —
# 파일에 암호 API 가 있을 때만 IV 문맥으로 본다.
_BS_IV_WORD = re.compile(r"\biv\b", re.I)
_BS_CRYPTO_API = re.compile(
    r"\b(?:createCipheriv|createDecipheriv|createCipher|createHmac|Cipher|getInstance|encrypt|decrypt|crypto)\b",
    re.I,
)
# 암호 헬퍼의 대체 구현(plain-HTTP 데모용 fallback) 문맥 — MEDIUM.
_BS_CRYPTO_HELPER_CTX = re.compile(
    r"(?:randomUuid|randomBytes|getRandomValues|web[-_]?crypto|randomCode|makeCode|"
    r"generateToken|makeToken|randomToken|randomString|fallbackRandom)",
    re.I,
)
_BS_DECL_ANY = re.compile(
    r"^\s*(?:(?:export|default|public|private|protected|static|final|async)\s+)*"
    r"(?:def|function|func|class|interface|const|let|var)\b|\)\s*\{\s*$|=>\s*\{",
    re.I,
)


def _bs_decl_window(line: str, ctx: Dict) -> List[str]:
    decl = [ln for ln in _prev_lines(ctx, 6)
            if _BS_DECL_ANY.search(ln) and not _BS_COMMENT_LINE.match(ln)]
    return [line] + decl


def _bs_secret_rand_context(line: str, ctx: Dict) -> bool:
    window = _bs_decl_window(line, ctx)
    base = _path(ctx).rsplit("/", 1)[-1]
    if base:
        window = window + [base]
    if not any(_BS_SECRET_RAND_CTX.search(w) for w in window):
        return False
    stripped = [_BS_IV_WORD.sub(" ", w) for w in window]
    if (not any(_BS_SECRET_RAND_CTX.search(w) for w in stripped)
            and not _bs_file_code_has(ctx, _BS_CRYPTO_API.pattern)):
        return False
    return True


def _bs_helper_rand_context(line: str, ctx: Dict) -> bool:
    if any(_BS_CRYPTO_HELPER_CTX.search(w) for w in _bs_decl_window(line, ctx)):
        return True
    base = _path(ctx).rsplit("/", 1)[-1]
    return bool(base and _BS_CRYPTO_HELPER_CTX.search(base))


@register("crypto_bs_insecure_random")
def crypto_bs_insecure_random(line: str, match: Any, ctx: Dict) -> bool:
    """비밀 문맥이면 HIGH, 암호 헬퍼의 대체 구현이면 MEDIUM. 그 밖의 일반 용도는 보고하지 않는다.

    계획서의 «MEDIUM(일반)» 을 240개 저장소 파일럿에 그대로 적용하자 일반 Math.random()·
    random.Random(seed) 대부분이 UI·샘플 시드·객체 id (오탐률 20% 초과)라, 필터를 보강해
    **비밀 문맥과 암호 헬퍼 대체 구현만** 남긴다. 일반 사용은 기존 난수 룰(KISA-2-09·
    KR-2-03·ULTRA-CRYPTO-006)이 문맥 LOW 로 계속 다룬다.
    """
    if _bs_secret_rand_context(line, ctx):
        return True
    return _bs_helper_rand_context(line, ctx)


@register_severity("crypto_bs_insecure_random")
def _severity_crypto_bs_random(line: str, match: Any, ctx: Dict) -> Optional[str]:
    if _bs_secret_rand_context(line, ctx):
        return "HIGH"
    if _bs_helper_rand_context(line, ctx):
        return "MEDIUM"
    return None


# ── CRYPTO-BS-006: TLS·인증서 검증 해제 ───────────────────────────────────────
_BS_DEV_ONLY = re.compile(
    r"(?:#|//|/\*)\s*.*(?:dev[-_ ]?only|development[-_ ]?only|dev\s*(?:mode|용|환경)|"
    r"개발용|로컬\s*테스트|self[-_ ]?signed.*(?:dev|local)|(?:dev|local).*self[-_ ]?signed|"
    r"자체\s*서명.*(?:개발|테스트|로컬))",
    re.I,
)
_BS_HTTP_CTX = re.compile(
    r"(?:requests|httpx|session|urlopen|urllib|aiohttp|ClientSession|"
    r"\.(?:get|post|put|patch|delete|head|request)\s*\(|http|https|ssl|tls)",
    re.I,
)


@register("crypto_bs_tls_verify")
def crypto_bs_tls_verify(line: str, match: Any, ctx: Dict) -> bool:
    """`verify=False` 는 HTTP/TLS 클라이언트 자리에서만 본다 — JWT `jwt.decode(verify=False)` 는
    TLS 검증 해제가 아니다(그 줄은 JWT 룰의 몫이다). 개발용 자체서명 표시는 건너뛴다."""
    text = match.group(0) if hasattr(match, "group") else str(match)
    if _BS_DEV_ONLY.search(line):
        return False
    if re.match(r"\s*verify\s*=\s*False", text, re.I):
        return bool(_BS_HTTP_CTX.search(line))
    return True


def summary() -> Dict[str, List[str]]:
    return {"filters": sorted(FILTERS)}
