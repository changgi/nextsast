#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""measure_facts.py — README·쇼케이스에 적는 수치를 코드에서 다시 잰다.

문서에 적힌 숫자의 **유일한 출처**가 되려고 만든 스크립트다. `scripts/verify_doc_sync.py` 의
probe/measure 가 여기 값을 읽어 문서와 대조한다(문서 ↔ 코드).

    python3 scripts/measure_facts.py            # JSON 한 장
    python3 scripts/measure_facts.py --pretty

재는 것
  rules_ultra      Ultra 규칙 = engine(61) + extended(28) + part3(46) + crypto_bs(6)
  rules_multilang  멀티언어 규칙 19
  rules_total      Ultra 141 + 멀티언어 19 = 160  ← README 「Ultra Rule 160개」
  rules_v5         v5 규칙 세트(구 세대, 총계에 넣지 않는다)
  tests_collected  `pytest tests --collect-only` 수집 수(README 「1,036 수집」)
  api_http/api_ws  api/api_server.py 의 @app.get|post|... 수(HTTP 213)와 @app.websocket 수(2)

'룰 171' 처럼 어떤 모듈 합으로도 나오지 않는 수치는 여기서 나오지 않는다 — 그런 수치는 문서에 쓰지 않는다.
"""
from __future__ import annotations

import sys as _facts_sys  # Windows CP949 콘솔에서도 한글이 깨지지 않게

for _facts_stream in (_facts_sys.stdout, _facts_sys.stderr):
    try:  # pragma: no cover
        _facts_stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import argparse
import importlib
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

ULTRA_MODULES = {
    "rules.world_class.ultra_rules_engine": "ULTRA_RULES",
    "rules.world_class.ultra_rules_extended": "EXTENDED_RULES",
    "rules.world_class.ultra_rules_part3": "PART3_RULES",
    "rules.world_class.ultra_rules_crypto_bs": "CRYPTO_BS_RULES",
}


def _count(module: str, attr: str) -> int:
    mod = importlib.import_module(module)
    return len(getattr(mod, attr))


def measure(collect_tests: bool = True) -> dict:
    ultra = sum(_count(m, a) for m, a in ULTRA_MODULES.items())
    multilang = _count("rules.world_class.ultra_rules_multilang", "MULTILANG_RULES_DICTS")
    v5 = _count("rules.rules_v5", "RULES_V5")

    out = {
        "rules_ultra": ultra,
        "rules_multilang": multilang,
        "rules_total": ultra + multilang,
        "rules_v5": v5,
        "rules_ultra_parts": {m.split(".")[-1]: _count(m, a) for m, a in ULTRA_MODULES.items()},
    }

    src = (ROOT / "api" / "api_server.py").read_text(encoding="utf-8", errors="replace")
    out["api_http"] = len(re.findall(r"@app\.(?:get|post|put|delete|patch)\b", src))
    out["api_ws"] = len(re.findall(r"@app\.websocket\b", src))

    if collect_tests:
        r = subprocess.run([sys.executable, "-m", "pytest", "tests", "-q", "--collect-only"],
                           cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=300)
        m = re.search(r"(\d+)\s+tests?\s+collected", r.stdout + r.stderr)
        out["tests_collected"] = int(m.group(1)) if m else None
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="문서에 적는 수치를 코드에서 다시 잰다")
    ap.add_argument("--pretty", action="store_true", help="사람이 읽는 형태")
    ap.add_argument("--no-collect", action="store_true", help="pytest 수집 수집 생략(빠름)")
    args = ap.parse_args(argv)
    facts = measure(collect_tests=not args.no_collect)
    print(json.dumps(facts, ensure_ascii=False, indent=2 if args.pretty else None))
    missing = [k for k, v in facts.items() if v is None]
    return 1 if missing else 0


if __name__ == "__main__":
    raise SystemExit(main())
