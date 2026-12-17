"""
scanner/patch_snippet_generator.py
NextSAST v7.1 — 자동 패치 코드 스니펫 생성기

취약점 발견 시 언어별 안전한 대체 코드를 자동 생성합니다.
AI 기반 코드 수정 제안으로 개발자 수정 속도를 높입니다.
"""
from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

# 취약점 패턴 → 안전 코드 변환 DB
# ── 예시·수정 스니펫 카탈로그 — data/snippets/patch_db.json ──────────────────
# 2026-12-17 5차 자기탐지 정리: 취약 예시 문자열을 코드에 두면 스캐너가 자기
# 지식베이스를 취약 코드로 잡는다(scanner/· kisa/ 몫). 룰 카탈로그(rules/)와
# 같은 성격의 데이터라 JSON 으로 분리한다(스캔 정책도 data/snippets/ 를 픽스처로 본다).
_SNIPPETS_JSON = Path(__file__).resolve().parents[1] / "data" / "snippets" / "patch_db.json"
_SNIPPETS: Dict[str, Any] = json.loads(_SNIPPETS_JSON.read_text(encoding="utf-8"))
PATCH_DB = _SNIPPETS["PATCH_DB"]


class PatchSnippetGenerator:
    """취약점별 언어별 안전 코드 스니펫 생성"""

    def get_snippet(self, rule_id: str,
                     lang: str = None) -> Optional[Dict]:
        """규칙 ID → 패치 스니펫"""
        # 직접 매핑
        if rule_id in PATCH_DB:
            return PATCH_DB[rule_id]
        # 유사 매핑
        for key, val in PATCH_DB.items():
            if rule_id.upper().startswith(key.split("-")[0]+"-"+key.split("-")[1]):
                if not lang or val.get("lang","") == lang:
                    return val
        return None

    def get_for_findings(self, findings: List[Dict]) -> List[Dict]:
        """발견 목록 → 패치 스니펫 일괄 생성"""
        results = []
        for f in findings:
            rule_id  = f.get("rule_id","")
            lang     = self._detect_lang(f)
            snippet  = self.get_snippet(rule_id, lang)
            if snippet:
                results.append({
                    "rule_id":   rule_id,
                    "severity":  f.get("severity",""),
                    "filepath":  f.get("filepath",""),
                    "line":      f.get("line",0),
                    "snippet":   snippet,
                    "has_patch": True,
                })
        return results

    def generate_pr_body(self, findings: List[Dict]) -> str:
        """GitHub PR 본문 자동 생성"""
        patches = self.get_for_findings(findings)
        if not patches:
            return "## NextSAST v7.1 자동 패치 제안\n\n수동 분석이 필요합니다."

        body  = "## 🔧 NextSAST v7.1 자동 패치 제안\n\n"
        body += f"총 {len(patches)}개 취약점에 대한 패치 스니펫입니다.\n\n"
        for p in patches[:5]:
            s = p["snippet"]
            body += f"### `{p['rule_id']}` — {s.get('title','')}\n\n"
            if p.get("filepath"):
                body += f"📁 파일: `{p['filepath']}`"
                if p.get("line"):
                    body += f" (라인 {p['line']})"
                body += "\n\n"
            body += f"**Before:**\n```{s.get('lang','')}\n{s.get('before','')}\n```\n\n"
            body += f"**After:**\n```{s.get('lang','')}\n{s.get('after','')}\n```\n\n"
            body += "---\n\n"
        body += "*NextSAST v7.1 PatchSnippetGenerator 자동 생성*"
        return body

    def _detect_lang(self, finding: Dict) -> str:
        fp = finding.get("filepath","").lower()
        ext_map = {
            ".py":"python",".js":"javascript",".ts":"javascript",
            ".java":"java",".tf":"terraform",".go":"go",".rb":"ruby",
            ".php":"php",".cs":"csharp",
        }
        for ext, lang in ext_map.items():
            if fp.endswith(ext):
                return lang
        return finding.get("language","")

    def list_supported_rules(self) -> List[str]:
        return list(PATCH_DB.keys())

    def stats(self) -> Dict:
        by_lang = {}
        for v in PATCH_DB.values():
            lang = v.get("lang","other")
            by_lang[lang] = by_lang.get(lang,0) + 1
        return {
            "total_snippets": len(PATCH_DB),
            "by_language":    by_lang,
            "rules":          list(PATCH_DB.keys()),
        }
