#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""e2e_gate.py — 배포된 실물 · 실제 실행 파일로 **한 바퀴 돌려 보는** E2E 관문

왜 필요한가
  올리브영 테크 컨퍼런스 2026 `O-3`(1,000+ 레거시 화면을 24시간 Software Factory 로)의 교훈은
  "화면이 그려졌다"와 "그 화면이 배포된 주소에서 실제로 열린다"가 다르다는 것이다. 단위 시험이
  전부 초록이어도 배포는 500 을 낼 수 있고, CLI 는 인자 하나가 바뀌어도 조용히 빈 결과를 낸다.
  그래서 마지막 관문은 **실제 주소·실제 렌더링·실제 CLI 왕복**을 한 번 이상 통과해야 한다.

무엇을 하나
  스펙(JSON)의 check 마다 하나의 왕복을 돌린다.
    · http  — 실제 URL 을 열어 상태코드·본문 표지·최소 크기·응답 시간·(MCP 라면) JSON-RPC 응답을 확인
    · cli   — 실제 명령을 돌려 종료코드·출력 문구·정규식·시간, 그리고 **남은 산출물**(파일·JSON 경로)을 확인
    · render— 정적 HTML 파일을 실제로 파싱해 요소·개수·접근성 표지를 확인(브라우저 없이 하는 렌더 검사)
  각 check 는 `requires`(network · command:node · file:경로 …)를 먼저 본다. 요구가 없으면 **건너뜀**으로
  적고 **통과로 세지 않는다** — 못 잰 것을 초록으로 위장하지 않는 것이 이 하네스의 첫 규칙이다.

쓰는 법
  python3 scripts/e2e_gate.py                        # 스펙 옆 e2e_gate.json
  python3 scripts/e2e_gate.py --spec scripts/e2e_gate.json --json reports/e2e.json
  python3 scripts/e2e_gate.py --only live-page       # 한 check 만
  python3 scripts/e2e_gate.py --strict               # 건너뜀이 하나라도 있으면 실패
  python3 scripts/e2e_gate.py --issue reports/issues # 실패·건너뜀을 이슈 초안으로 남긴다
  python3 scripts/e2e_gate.py --selftest             # 하네스 자체 시험(임시 서버)

종료코드: 0 통과(건너뜀은 알리되 통과) · 1 실패 · 2 스펙 없음/스펙 오류

스펙 예
  {
    "version": 1,
    "name": "kofiu-harness",
    "timeout": 120,
    "issue": {"repo": "changgi/kofiu-harness", "labels": ["gate", "e2e"]},
    "checks": [
      {"id": "live-page", "why": "배포된 하네스 첫 화면이 열리는가", "kind": "http",
       "url": "https://kofiu.archives.ai.kr/harness/", "requires": ["network"],
       "expect": {"status": 200, "contains": ["#analyzer"], "min_bytes": 50000, "max_seconds": 15}},
      {"id": "cli-roundtrip", "why": "가상 거래 500행이 판정까지 가는가", "kind": "cli",
       "command": "{py} scripts/generate_synthetic_xlsx.py --rows 500 --out {tmp}/in --seed 7 && {py} scripts/kofiu_analyze.py --input {tmp}/in --out {tmp}/out --quiet",
       "expect": {"exit": 0},
       "artifacts": [{"path": "{tmp}/out/summary.json", "json_path": "alerts", "min": 1}]}
    ]
  }
"""
from __future__ import annotations

import sys as _e2e_sys  # Windows CP949 콘솔에서도 한글이 깨지지 않게
for _e2e_stream in (_e2e_sys.stdout, _e2e_sys.stderr):
    try:  # pragma: no cover
        _e2e_stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

DEFAULT_SPEC_NAME = "e2e_gate.json"
UA = "ai-dev-toolkit-e2e-gate/1.0 (+https://changgi.archives.ai.kr)"  # 브라우저 위장 금지 — 거부(403)는 우회하지 않고 실패로 남긴다


# ── 스펙 ────────────────────────────────────────────────────────────────
def load_spec(path: pathlib.Path) -> dict:
    spec = json.loads(path.read_text(encoding="utf-8"))
    checks = spec.get("checks")
    if not isinstance(checks, list) or not checks:
        raise SystemExit(f"스펙에 checks 가 없다: {path}")
    for c in checks:
        if c.get("kind") not in ("http", "cli", "render"):
            raise SystemExit(f"check {c.get('id')!r} 의 kind 가 http/cli/render 가 아니다")
        if not c.get("id"):
            raise SystemExit("모든 check 에 id 가 필요하다")
    return spec


def resolve_root(spec: dict, spec_path: pathlib.Path) -> pathlib.Path:
    return (spec_path.parent / spec.get("root", ".")).resolve()


# ── 요구사항(건너뜀 판정) ─────────────────────────────────────────────────
def requirement_missing(req: str, root: pathlib.Path) -> str | None:
    """요구가 충족되지 않으면 이유 한 줄, 충족되면 None."""
    if req == "network":
        # DNS·라우팅이 살아 있는지만 본다(대상 서버가 죽은 것은 실패로 남겨야 한다).
        try:
            urllib.request.urlopen("https://example.com", timeout=8).read(64)
            return None
        except urllib.error.URLError as exc:
            return f"네트워크 없음({exc.reason})"
        except Exception as exc:  # pragma: no cover
            return f"네트워크 확인 실패({exc})"
    if req.startswith("command:"):
        prog = req.split(":", 1)[1]
        if shutil.which(prog) is None:
            return f"`{prog}` 없음"
        return None
    if req.startswith("file:"):
        rel = req.split(":", 1)[1]
        if not (root / rel).exists():
            return f"`{rel}` 없음"
        return None
    if req.startswith("env:"):
        name = req.split(":", 1)[1]
        if not os.environ.get(name):
            return f"환경변수 `{name}` 없음"
        return None
    return f"모르는 요구 `{req}`"


def unmet(check: dict, root: pathlib.Path) -> list[str]:
    out = []
    for req in check.get("requires") or []:
        why = requirement_missing(req, root)
        if why:
            out.append(why)
    return out


# ── http ───────────────────────────────────────────────────────────────
def http_body(raw: str) -> str:
    """SSE(`event:`/`data:`)면 data 줄을 이어 붙인 JSON 으로, 아니면 원문."""
    if raw.lstrip().startswith("event:") or "\ndata: " in raw or raw.startswith("data: "):
        parts = []
        for line in raw.splitlines():
            if line.startswith("data:"):
                parts.append(line[5:].strip())
        if parts:
            return "\n".join(parts)
    return raw


def json_path_get(obj, path: str):
    """`result.tools` 같은 점 표기 경로. 없으면 KeyError."""
    cur = obj
    for part in [p for p in path.split(".") if p]:
        if isinstance(cur, list):
            cur = cur[int(part)]
        else:
            cur = cur[part]
    return cur


def run_http(check: dict, timeout: int) -> dict:
    url = check["url"]
    method = check.get("method", "GET").upper()
    headers = {"User-Agent": UA, **(check.get("headers") or {})}
    data = None
    if check.get("body") is not None:
        data = check["body"].encode("utf-8") if isinstance(check["body"], str) else \
            json.dumps(check["body"], ensure_ascii=False).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            status = r.status
            raw = r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        status = exc.code
        raw = exc.read().decode("utf-8", "replace")
    seconds = time.perf_counter() - t0
    return {"status": status, "body": raw, "seconds": seconds}


def judge_http(expect: dict, got: dict) -> list[str]:
    problems = []
    want = expect.get("status")
    st = got["status"]
    if want is not None:
        allowed = want if isinstance(want, list) else [want]
        ok = any((st == int(w)) if not isinstance(w, str) else True for w in allowed)
        # "2xx" 같은 표기도 받는다
        if isinstance(want, str) and want.endswith("xx") and st // 100 == int(want[0]):
            ok = True
        if not ok and not (isinstance(want, str) and want.endswith("xx")):
            problems.append(f"HTTP {st} — {want} 기대")
    body = http_body(got["body"])
    for needle in expect.get("contains", []):
        if needle not in got["body"] and needle not in body:
            problems.append(f"본문에 {needle!r} 없음")
    for needle in expect.get("not_contains", []):
        if needle in got["body"]:
            problems.append(f"본문에 {needle!r} 가 남음")
    if expect.get("min_bytes") and len(got["body"].encode("utf-8")) < int(expect["min_bytes"]):
        problems.append(f"{len(got['body'].encode('utf-8'))}바이트 — {expect['min_bytes']}바이트 이상 기대")
    if expect.get("max_seconds") and got["seconds"] > float(expect["max_seconds"]):
        problems.append(f"{got['seconds']:.1f}초 — {expect['max_seconds']}초 안에 끝나야 함")
    if expect.get("json"):
        spec = expect["json"]
        try:
            obj = json.loads(body)
        except json.JSONDecodeError as exc:
            problems.append(f"JSON 으로 읽히지 않는다({exc})")
        else:
            for item in (spec if isinstance(spec, list) else [spec]):
                path = item.get("path", "")
                try:
                    val = json_path_get(obj, path) if path else obj
                except (KeyError, IndexError, ValueError):
                    problems.append(f"JSON 경로 {path!r} 없음")
                    continue
                if "min" in item and isinstance(val, (list, int, str)):
                    n = len(val) if not isinstance(val, int) else val
                    if n < int(item["min"]):
                        problems.append(f"{path} = {n} — {item['min']} 이상 기대")
                if "equals" in item and val != item["equals"]:
                    problems.append(f"{path} = {val!r} — {item['equals']!r} 기대")
                if item.get("pattern") and isinstance(val, str) and \
                        not re.search(item["pattern"], val):
                    problems.append(f"{path} 가 정규식 {item['pattern']!r} 과 다르다")
    return problems


# ── render(정적 HTML) ───────────────────────────────────────────────────
def run_render(check: dict, root: pathlib.Path) -> dict:
    import html.parser

    rel = check.get("file") or check["url"]
    path = (root / rel).resolve()
    text = path.read_text(encoding="utf-8", errors="replace")

    class Counter(html.parser.HTMLParser):
        def __init__(self):
            super().__init__()
            self.tags = {}
            self.h1 = 0
            self.img_no_alt = 0
            self.text = []

        def handle_starttag(self, tag, attrs):
            self.tags[tag] = self.tags.get(tag, 0) + 1
            if tag == "h1":
                self.h1 += 1
            if tag == "img":
                a = dict(attrs)
                if not (a.get("alt") or "").strip() and a.get("alt") is None:
                    self.img_no_alt += 1

        def handle_data(self, data):
            if data.strip():
                self.text.append(data.strip())

    c = Counter()
    c.feed(text)
    return {"bytes": len(text.encode("utf-8")), "tags": c.tags, "h1": c.h1,
            "img_no_alt": c.img_no_alt, "text": " ".join(c.text)}


def judge_render(expect: dict, got: dict) -> list[str]:
    problems = []
    for tag, want in (expect.get("tags") or {}).items():
        have = got["tags"].get(tag, 0)
        if isinstance(want, list):  # [min, max]
            if not (want[0] <= have <= want[1]):
                problems.append(f"<{tag}> {have}개 — {want[0]}~{want[1]} 기대")
        elif have != int(want):
            problems.append(f"<{tag}> {have}개 — {want} 기대")
    for tag, least in (expect.get("tags_min") or {}).items():
        have = got["tags"].get(tag, 0)
        if have < int(least):
            problems.append(f"<{tag}> {have}개 — {least}개 이상 기대")
    if expect.get("h1") is not None and got["h1"] != int(expect["h1"]):
        problems.append(f"h1 {got['h1']}개 — {expect['h1']} 기대")
    if expect.get("min_bytes") and got["bytes"] < int(expect["min_bytes"]):
        problems.append(f"{got['bytes']}바이트 — {expect['min_bytes']}바이트 이상 기대")
    for needle in expect.get("contains", []):
        if needle not in got["text"]:
            problems.append(f"본문에 {needle!r} 없음")
    return problems


# ── cli ────────────────────────────────────────────────────────────────
def expand(cmd: str, tmp: pathlib.Path) -> str:
    return (cmd.replace("{py}", f'"{sys.executable}"')
               .replace("{tmp}", str(tmp).replace("\\", "/")))


def _argv(cmd: str) -> list[str]:
    """명령 문자열 → 인자 목록. 셸을 거치지 않는다(KISA-1-05 · CWE-78).

    게이트가 돌리는 명령은 저장소의 시험 정의에서 오지만, 스캐너 자신이 `shell=True` 로
    명령을 실행하는 모습을 남길 이유는 없다. 문자열은 `shlex.split` 으로 나눈다.
    """
    import shlex
    return shlex.split(cmd, posix=(os.name != "nt"))


def run_cli(check: dict, root: pathlib.Path, tmp: pathlib.Path, timeout: int) -> dict:
    cmd = expand(check["command"], tmp)
    t0 = time.perf_counter()
    try:
        r = subprocess.run(_argv(cmd), cwd=str(root), capture_output=True,
                           text=True, encoding="utf-8", errors="replace", timeout=timeout)
        rc, out = r.returncode, (r.stdout or "") + (r.stderr or "")
    except subprocess.TimeoutExpired as exc:
        out = ""
        for part in (exc.stdout, exc.stderr):
            if part:
                out += part if isinstance(part, str) else part.decode("utf-8", "replace")
        rc, out = 124, out + f"\n[시간 초과 {timeout}초]"
    return {"rc": rc, "out": out, "seconds": time.perf_counter() - t0}


def judge_cli(expect: dict, got: dict, artifacts: list, tmp: pathlib.Path) -> list[str]:
    problems = []
    want = str(expect.get("exit", 0))
    rc = got["rc"]
    allowed = [int(x) for x in (want if isinstance(want, list) else [want])
               if str(x).lstrip("-").isdigit()] or [0]
    if rc not in allowed:
        problems.append(f"종료코드 {rc} — {allowed} 기대")
    for needle in expect.get("output_has", []):
        if needle not in got["out"]:
            problems.append(f"출력에 {needle!r} 없음")
    for needle in expect.get("output_not_has", []):
        if needle in got["out"]:
            problems.append(f"출력에 {needle!r} 가 남음")
    if expect.get("pattern") and not re.search(expect["pattern"], got["out"]):
        problems.append(f"정규식 {expect['pattern']!r} 과 일치하는 줄 없음")
    if expect.get("max_seconds") and got["seconds"] > float(expect["max_seconds"]):
        problems.append(f"{got['seconds']:.1f}초 — {expect['max_seconds']}초 안에 끝나야 함")
    for art in artifacts:
        path = pathlib.Path(expand(art["path"], tmp))
        if not path.exists():
            problems.append(f"산출물 {art['path']} 이(가) 없다 — 명령이 끝까지 가지 않았다")
            continue
        if art.get("min_bytes") and path.stat().st_size < int(art["min_bytes"]):
            problems.append(f"{art['path']} {path.stat().st_size}바이트 — {art['min_bytes']} 이상 기대")
        if art.get("json_path") or art.get("json_min"):
            try:
                obj = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            except json.JSONDecodeError as exc:
                problems.append(f"{art['path']} 가 JSON 이 아니다({exc})")
                continue
            if art.get("json_path"):
                try:
                    val = json_path_get(obj, art["json_path"])
                except (KeyError, IndexError, ValueError):
                    problems.append(f"{art['path']} 에 {art['json_path']} 없음")
                    continue
                least = art.get("min", art.get("json_min"))
                if least is not None:
                    n = len(val) if isinstance(val, (list, dict, str)) else val
                    if n < int(least):
                        problems.append(f"{art['path']}:{art['json_path']} = {n} — {least} 이상 기대")
        if art.get("pattern"):
            if not re.search(art["pattern"], path.read_text(encoding="utf-8", errors="replace")):
                problems.append(f"{art['path']} 가 정규식 {art['pattern']!r} 과 다르다")
        if art.get("not_pattern"):
            if re.search(art["not_pattern"], path.read_text(encoding="utf-8", errors="replace")):
                problems.append(f"{art['path']} 에 {art['not_pattern']!r} 가 남아 있다 — 가려졌어야 한다")
    return problems


# ── 실행 ───────────────────────────────────────────────────────────────
def run_checks(spec: dict, root: pathlib.Path, only: str | None) -> list[dict]:
    results = []
    default_timeout = int(spec.get("timeout", 120))
    for check in spec["checks"]:
        cid = check["id"]
        if only and only != cid:
            continue
        entry = {"id": cid, "kind": check["kind"], "why": check.get("why", ""),
                 "target": check.get("url") or check.get("file") or check.get("command", "")}
        missing = unmet(check, root)
        if missing:
            entry.update({"state": "skip", "problems": missing, "seconds": 0.0})
            results.append(entry)
            continue
        timeout = int(check.get("timeout", default_timeout))
        with tempfile.TemporaryDirectory(prefix="e2e-gate-") as td:
            tmp = pathlib.Path(td)
            try:
                if check["kind"] == "http":
                    got = run_http(check, timeout)
                    problems = judge_http(check.get("expect") or {}, got)
                    entry.update({"state": "pass" if not problems else "fail",
                                  "status": got["status"], "seconds": round(got["seconds"], 2),
                                  "problems": problems, "tail": [got["body"][:160]]})
                elif check["kind"] == "render":
                    got = run_render(check, root)
                    problems = judge_render(check.get("expect") or {}, got)
                    entry.update({"state": "pass" if not problems else "fail",
                                  "bytes": got["bytes"], "seconds": 0.0, "problems": problems})
                else:
                    got = run_cli(check, root, tmp, timeout)
                    problems = judge_cli(check.get("expect") or {}, got,
                                         check.get("artifacts") or [], tmp)
                    entry.update({"state": "pass" if not problems else "fail",
                                  "rc": got["rc"], "seconds": round(got["seconds"], 2),
                                  "problems": problems,
                                  "tail": [l for l in got["out"].strip().splitlines() if l.strip()][-3:]})
            except Exception as exc:  # 네트워크·파싱 등 예상 밖 — 통과로 세지 않는다
                entry.update({"state": "fail", "seconds": 0.0,
                              "problems": [f"{type(exc).__name__}: {exc}"], "tail": []})
        results.append(entry)
    return results


def print_results(results: list[dict]) -> None:
    mark = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP"}
    for r in results:
        extra = ""
        if r["kind"] == "http" and "status" in r:
            extra = f"HTTP {r['status']}"
        elif r["kind"] == "cli" and "rc" in r:
            extra = f"rc {r['rc']}"
        print(f"  [{mark[r['state']]}] {r['id']}  ({r['kind']}, {r['seconds']}s{', ' + extra if extra else ''})")
        if r["why"]:
            print(f"         왜: {r['why']}")
        print(f"         대상: {r['target'][:150]}")
        for p in r["problems"]:
            print(f"         ✗ {p}")
        if r["state"] == "fail":
            for line in (r.get("tail") or [])[:3]:
                print(f"         | {line[:160]}")


ISSUE_TEMPLATE = """# {title}

- 관문: `{name}` · {when} · 스펙 `{spec}`
- 결과: 통과 {passed} · 실패 {failed} · 건너뜀 {skipped}

## 실패

{failures}

## 건너뜀 (통과로 세지 않았다)

{skips}

## 다시 돌리는 명령

```bash
{rerun}
```

<!-- 이 초안은 scripts/e2e_gate.py --issue 가 자동으로 만들었다. 확인한 뒤 올린다. -->
"""


def write_issue(out_dir: pathlib.Path, spec: dict, results: list[dict], spec_path: pathlib.Path,
                rerun: str) -> pathlib.Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M")
    name = spec.get("name") or spec_path.stem
    passed = [r for r in results if r["state"] == "pass"]
    failed = [r for r in results if r["state"] == "fail"]
    skipped = [r for r in results if r["state"] == "skip"]
    title = spec.get("issue", {}).get("title") or f"[gate] {name} E2E — 실패 {len(failed)} · 건너뜀 {len(skipped)}"
    failures = "\n".join(
        f"- `{r['id']}` ({r['kind']}) — {r['why'] or r['target']}\n" +
        "\n".join(f"  - ✗ {p}" for p in r["problems"]) for r in failed) or "- 없음"
    skips = "\n".join(f"- `{r['id']}` — {', '.join(r['problems'])}" for r in skipped) or "- 없음"
    body = ISSUE_TEMPLATE.format(
        title=title, name=name, when=time.strftime("%Y-%m-%d %H:%M"), spec=spec_path.name,
        passed=len(passed), failed=len(failed), skipped=len(skipped),
        failures=failures, skips=skips, rerun=rerun)
    path = out_dir / f"{stamp}-{re.sub(r'[^A-Za-z0-9_.-]', '-', str(name))}.md"
    path.write_text(body, encoding="utf-8")
    repo = (spec.get("issue") or {}).get("repo")
    labels = (spec.get("issue") or {}).get("labels") or []
    cmd = "gh issue create" + (f" --repo {repo}" if repo else "") + \
          f" --title {json.dumps(title, ensure_ascii=False)}" + \
          (f" --label {','.join(labels)}" if labels else "") + f" --body-file {path}"
    (path.with_suffix(".cmd")).write_text(cmd + "\n", encoding="utf-8")
    return path


# ── 하네스 자체 시험 ─────────────────────────────────────────────────────
def selftest() -> int:
    """임시 HTTP 서버로 '통과해야 하는 것'과 '실패해야 하는 것'을 만들어 판정을 시험한다."""
    import http.server
    import threading

    state = {"body": "<html><body><div id='analyzer'></div>" + "x" * 400 + "</body></html>"}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            if self.path.startswith("/mcp"):
                payload = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "a"}, {"name": "b"}]}}
                body = ("event: message\ndata: " + json.dumps(payload) + "\n\n").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_GET(self):
            if self.path.startswith("/mcp"):
                payload = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "a"}, {"name": "b"}]}}
                body = ("event: message\ndata: " + json.dumps(payload) + "\n\n").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/boom"):
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b"boom")
                return
            body = state["body"].encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    cases: list[tuple[str, bool, list]] = []
    try:
        spec = {
            "version": 1, "name": "selftest", "timeout": 30,
            "checks": [
                {"id": "page-ok", "kind": "http", "url": base + "/",
                 "expect": {"status": 200, "contains": ["analyzer"], "min_bytes": 100}},
                {"id": "page-missing-marker", "kind": "http", "url": base + "/",
                 "expect": {"status": 200, "contains": ["없는표지"]}},
                {"id": "server-error", "kind": "http", "url": base + "/boom",
                 "expect": {"status": 200}},
                {"id": "mcp-sse", "kind": "http", "method": "POST", "url": base + "/mcp",
                 "body": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                 "expect": {"status": 200, "json": {"path": "result.tools", "min": 2}}},
                {"id": "skipped-no-node", "kind": "http", "url": base + "/",
                 "requires": ["command:definitely-not-a-real-binary-xyz"],
                 "expect": {"status": 200}},
                {"id": "cli-ok", "kind": "cli",
                 "command": "{py} -c \"print('roundtrip ok')\"",
                 "expect": {"exit": 0, "output_has": ["roundtrip ok"]}},
                {"id": "cli-wrong-exit", "kind": "cli",
                 "command": "{py} -c \"import sys; print('nope'); sys.exit(3)\"",
                 "expect": {"exit": 0}},
                {"id": "cli-artifact-missing", "kind": "cli",
                 "command": "{py} -c \"print('x')\"",
                 "artifacts": [{"path": "{tmp}/never.json", "min_bytes": 10}]},
                {"id": "cli-leak", "kind": "cli",
                 "command": "{py} -c \"import pathlib,sys; p=pathlib.Path(sys.argv[1]); p.write_text('서지호 원문', encoding='utf-8')\" {tmp}/leak.txt",
                 "artifacts": [{"path": "{tmp}/leak.txt", "not_pattern": "서지호"}]},
            ],
        }
        with tempfile.TemporaryDirectory(prefix="e2e-selftest-") as td:
            tmp = pathlib.Path(td)
            spec_path = tmp / "spec.json"
            spec_path.write_text(json.dumps(spec, ensure_ascii=False), encoding="utf-8")
            results = run_checks(load_spec(spec_path), tmp, None)
            by = {r["id"]: r for r in results}
            cases.append(("정상 페이지를 통과로 본다", by["page-ok"]["state"] == "pass",
                          by["page-ok"]["problems"]))
            cases.append(("표지가 없는 페이지를 실패로 본다",
                          by["page-missing-marker"]["state"] == "fail", by["page-missing-marker"]["problems"]))
            cases.append(("HTTP 500 을 실패로 본다", by["server-error"]["state"] == "fail",
                          by["server-error"]["problems"]))
            cases.append(("SSE JSON-RPC 도구 목록을 읽는다", by["mcp-sse"]["state"] == "pass",
                          by["mcp-sse"]["problems"]))
            cases.append(("요구가 없으면 건너뜀 — 통과로 세지 않는다",
                          by["skipped-no-node"]["state"] == "skip", by["skipped-no-node"]["problems"]))
            cases.append(("CLI 왕복 성공을 통과로 본다", by["cli-ok"]["state"] == "pass",
                          by["cli-ok"]["problems"]))
            cases.append(("CLI 잘못된 종료코드를 실패로 본다", by["cli-wrong-exit"]["state"] == "fail",
                          by["cli-wrong-exit"]["problems"]))
            cases.append(("산출물이 없으면 실패로 본다", by["cli-artifact-missing"]["state"] == "fail",
                          by["cli-artifact-missing"]["problems"]))
            cases.append(("산출물에 남으면 안 되는 문자열이 남으면 실패로 본다",
                          by["cli-leak"]["state"] == "fail", by["cli-leak"]["problems"]))
            # 이슈 초안 — 실패·건너뜀이 본문에 그대로 적히는가
            issue = write_issue(tmp / "issues", spec, results, spec_path, "python3 scripts/e2e_gate.py")
            text = issue.read_text(encoding="utf-8")
            cases.append(("이슈 초안에 실패·건너뜀이 적힌다",
                          "page-missing-marker" in text and "skipped-no-node" in text, []))
            cases.append(("이슈 초안에 다시 돌릴 명령이 있다",
                          "python3 scripts/e2e_gate.py" in text, []))
            state["body"] = "<html></html>"  # 내용이 바뀌면 통과가 실패로 바뀌는지
            results2 = run_checks(load_spec(spec_path), tmp, "page-ok")
            cases.append(("서버 내용이 바뀌면 다시 실패로 본다",
                          results2 and results2[0]["state"] == "fail", results2[0]["problems"] if results2 else []))
    finally:
        srv.shutdown()

    failed = [c for c in cases if not c[1]]
    for name, ok, problems in cases:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + ("" if ok else f" — {problems}"))
    print(f"\n하네스 자기시험: 통과 {len(cases) - len(failed)} · 실패 {len(failed)}")
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="E2E 배포 관문 — 실제 주소·렌더·CLI 왕복")
    ap.add_argument("--spec", default=None, help="스펙 JSON (기본: 이 스크립트 옆 e2e_gate.json)")
    ap.add_argument("--only", default=None, help="check id 하나만")
    ap.add_argument("--list", action="store_true", help="check 목록만")
    ap.add_argument("--json", default=None, help="결과 JSON 저장")
    ap.add_argument("--issue", default=None, help="실패·건너뜀일 때 이슈 초안을 남길 폴더")
    ap.add_argument("--strict", action="store_true", help="건너뜀이 하나라도 있으면 실패")
    ap.add_argument("--selftest", action="store_true", help="하네스 자체 시험")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    spec_path = pathlib.Path(args.spec).resolve() if args.spec else \
        pathlib.Path(__file__).resolve().with_name(DEFAULT_SPEC_NAME)
    if not spec_path.exists():
        print(f"스펙이 없다: {spec_path}\n  --spec 로 지정하거나 같은 폴더에 {DEFAULT_SPEC_NAME} 을 둔다.")
        return 2
    spec = load_spec(spec_path)
    root = resolve_root(spec, spec_path)

    if args.list:
        for c in spec["checks"]:
            print(f"{c['id']}\t{c['kind']}\t{c.get('why', '')}")
        return 0

    print(f"E2E 배포 관문 — {spec.get('name') or spec_path.stem} · {root}")
    print(f"  스펙: {spec_path.name} · check {len(spec['checks'])}개\n")
    results = run_checks(spec, root, args.only)
    print_results(results)

    passed = [r for r in results if r["state"] == "pass"]
    failed = [r for r in results if r["state"] == "fail"]
    skipped = [r for r in results if r["state"] == "skip"]
    print(f"\n결과: 통과 {len(passed)} · 실패 {len(failed)} · 건너뜀 {len(skipped)}")
    for r in failed:
        print(f"  실패 — {r['id']}: {', '.join(r['problems'])}")
    for r in skipped:
        print(f"  건너뜀 — {r['id']}: {', '.join(r['problems'])} (통과로 세지 않았다)")

    rerun = f"python3 scripts/e2e_gate.py" + (f" --spec {args.spec}" if args.spec else "")
    if args.json:
        out = pathlib.Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({
            "gate": "e2e", "name": spec.get("name") or spec_path.stem, "spec": spec_path.name,
            "root": str(root), "when": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "passed": len(passed), "failed": len(failed), "skipped": len(skipped),
            "results": results}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"보고서: {out}")
    if args.issue and (failed or skipped):
        path = write_issue(pathlib.Path(args.issue), spec, results, spec_path, rerun)
        print(f"이슈 초안: {path}\n  올리려면: {path.with_suffix('.cmd').read_text(encoding='utf-8').strip()}")

    if failed:
        return 1
    if skipped and args.strict:
        print("\n--strict: 건너뜀이 있어 실패로 처리한다.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
