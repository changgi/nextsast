"""
scanner/patch_snippets_multilang.py
NextSAST v7.1.0 — Kotlin·Swift·Rust·TypeScript 패치 스니펫

참조:
  KISA SW보안약점 진단가이드 (SV-1~SV-EG-2)
  OWASP Top 10 2021
  CWE Top 25 2023
  po3nyo.tistory.com/91~95
"""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any, Dict

# ── 예시·수정 스니펫 카탈로그 — data/snippets/multilang_patch_db.json ──────────────────
# 2026-12-17 5차 자기탐지 정리: 취약 예시 문자열을 코드에 두면 스캐너가 자기
# 지식베이스를 취약 코드로 잡는다(scanner/· kisa/ 몫). 룰 카탈로그(rules/)와
# 같은 성격의 데이터라 JSON 으로 분리한다(스캔 정책도 data/snippets/ 를 픽스처로 본다).
_SNIPPETS_JSON = Path(__file__).resolve().parents[1] / "data" / "snippets" / "multilang_patch_db.json"
_SNIPPETS: Dict[str, Any] = json.loads(_SNIPPETS_JSON.read_text(encoding="utf-8"))
MULTILANG_PATCH_DB = _SNIPPETS["MULTILANG_PATCH_DB"]

MULTILANG_PATCH_COUNT = len(MULTILANG_PATCH_DB)
