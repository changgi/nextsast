"""
kisa/kisa_remediation_guide.py
NextSAST v7.1 — KISA 한국인터넷진흥원 보안취약점 조치방법 가이드

출처: 한국인터넷진흥원(KISA) 소프트웨어 보안약점 가이드
https://www.kisa.or.kr/2060305/form?postSeq=14&lang_type=KO

[가이드 목록]
  - SW 보안약점 진단 가이드 (Java·C·Python·PHP·Android)
  - 모바일 앱 보안취약점 조치방법 가이드
  - 클라우드 보안 취약점 조치방법
  - 개인정보 처리 보안취약점 가이드
  - 전자정부 프레임워크 보안취약점 조치방법
"""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

# KISA 공식 보안약점 가이드 — 43개 취약 유형 (SW 보안약점 진단 가이드 기준)
# ── 예시·수정 스니펫 카탈로그 — data/snippets/kisa_guide.json ──────────────────
# 2026-12-17 5차 자기탐지 정리: 취약 예시 문자열을 코드에 두면 스캐너가 자기
# 지식베이스를 취약 코드로 잡는다(scanner/· kisa/ 몫). 룰 카탈로그(rules/)와
# 같은 성격의 데이터라 JSON 으로 분리한다(스캔 정책도 data/snippets/ 를 픽스처로 본다).
_SNIPPETS_JSON = Path(__file__).resolve().parents[1] / "data" / "snippets" / "kisa_guide.json"
_SNIPPETS: Dict[str, Any] = json.loads(_SNIPPETS_JSON.read_text(encoding="utf-8"))
KISA_VULN_GUIDE = _SNIPPETS["KISA_VULN_GUIDE"]
KISA_CRYPTO_GUIDANCE = _SNIPPETS["KISA_CRYPTO_GUIDANCE"]
KISA_TO_ISMS = _SNIPPETS["KISA_TO_ISMS"]

# KISA 암호 알고리즘 권고 (2024)

# KISA 보안취약점 → ISMS-P 통제 매핑


class KISARemediationGuide:
    """KISA 보안취약점 조치방법 가이드 엔진"""

    def get_guide(self, sv_id: str) -> Optional[Dict]:
        return KISA_VULN_GUIDE.get(sv_id)

    def find_by_cwe(self, cwe_id: str) -> List[Dict]:
        return [
            {**v, "sv_id": k}
            for k, v in KISA_VULN_GUIDE.items()
            if v.get("cwe") == cwe_id
        ]

    def find_by_rule(self, rule_id: str) -> Optional[Dict]:
        """Ultra 규칙 ID → KISA 가이드 매핑"""
        rule_upper = rule_id.upper()
        cwe_rule_map = {
            "SQLI":      "SV-1",  "SQL":       "SV-1",
            "XSS":       "SV-2",  "SCRIPT":    "SV-2",
            "PATH":      "SV-3",  "TRAVERSAL": "SV-3",
            "CMD":       "SV-4",  "COMMAND":   "SV-4",
            "LDAP":      "SV-5",
            "CSRF":      "SV-6",
            "XXE":       "SV-7",  "XML_ENTITY":"SV-7",
            "SSRF":      "SV-8",
            "DESERIAL":  "SV-9",  "PICKLE":    "SV-9",
            "UPLOAD":    "SV-10",
            "HARDCODE":  "SV-20", "SECRET":    "SV-20",
            "WEAK_CRYPT":"SV-21", "MD5":       "SV-21", "SHA1":"SV-21",
            "AUTH":      "SV-22",
            "PII_KR":    "SV-40", "주민":      "SV-40",
            "EGOV":      "SV-EG-1",
        }
        for key, sv_id in cwe_rule_map.items():
            if key in rule_upper:
                guide = self.get_guide(sv_id)
                if guide:
                    return {**guide, "sv_id": sv_id}
        return None

    def get_isms_controls(self, sv_id: str) -> List[str]:
        return KISA_TO_ISMS.get(sv_id, [])

    def check_crypto_compliance(self, algorithm: str) -> Dict:
        """암호화 알고리즘 KISA 준수 여부 확인"""
        alg_upper = algorithm.upper().replace("-","")
        for category, info in KISA_CRYPTO_GUIDANCE.items():
            if category in ("reference","aria_info"):
                continue
            for alg in info.get("deprecated",[]):
                if alg.replace("-","").upper() in alg_upper:
                    return {
                        "compliant":   False,
                        "status":      "deprecated",
                        "category":    category,
                        "algorithm":   algorithm,
                        "recommended": info["recommended"],
                        "kisa_ref":    KISA_CRYPTO_GUIDANCE["reference"],
                    }
            for alg in info.get("recommended",[]):
                if alg.replace("-","").upper() in alg_upper:
                    return {
                        "compliant":   True,
                        "status":      "recommended",
                        "category":    category,
                        "algorithm":   algorithm,
                    }
        return {"compliant": None, "status": "unknown", "algorithm": algorithm}

    def get_kr_specific_guides(self) -> List[Dict]:
        """한국 특화 취약점 가이드만 반환"""
        return [
            {**v, "sv_id": k}
            for k, v in KISA_VULN_GUIDE.items()
            if v.get("kr_specific")
        ]

    def stats(self) -> Dict:
        kr_specific = sum(1 for v in KISA_VULN_GUIDE.values() if v.get("kr_specific"))
        by_cat = {}
        for v in KISA_VULN_GUIDE.values():
            cat = v.get("category","기타")
            by_cat[cat] = by_cat.get(cat,0) + 1
        return {
            "total_guides":  len(KISA_VULN_GUIDE),
            "kr_specific":   kr_specific,
            "by_category":   by_cat,
            "crypto_algos":  {
                cat: len(info.get("recommended",[]))
                for cat, info in KISA_CRYPTO_GUIDANCE.items()
                if isinstance(info, dict) and "recommended" in info
            },
            "isms_mappings": len(KISA_TO_ISMS),
            "source":        "한국인터넷진흥원(KISA) SW보안약점 진단가이드",
            "url":           "https://www.kisa.or.kr/",
        }
