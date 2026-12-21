"""
rules/overlap_dedupe.py — 같은 (파일, 줄) 중복 보고 정리 (CRYPTO-BS 정본과 기존 룰의 관계)

왜 있나
  Boneh–Shoup 《응용 암호학》 기준 암호 오용 룰 CRYPTO-BS-001~006 은 기존 룰이 이미 보던
  자리와 겹친다 — ULTRA-CRYPTO-001(약한 해시)·002(ECB)·003(하드코딩 키/IV)·006(예측 가능한
  난수), ULTRA-TLS-001(TLS 검증 해제), KISA 약한해시·하드코딩 키·난수·JWT 룰, Go/C#/Ruby
  취약 해시 룰, GO-SEC-006(InsecureSkipVerify).

  룰 정의는 지우지 않는다(기존 단위 시험과 이전 기준선 계보를 깨지 않기 위해서다).
  대신 **같은 (파일, 줄)에 정본(CRYPTO-BS) 룰이 이미 보고했으면 그 줄에서 기존 룰의
  같은 결함 보고를 내려놓는다**. 서로 다른 결함(예: ECB 한 줄에 하드코딩 키가 함께 있는
  `createCipheriv('aes-128-ecb', 'literal-key', ...)`)은 정본끼리라 둘 다 남는다.

  이 모듈은 순수 함수만 둔다 — 룰 엔진·L1 어댑터 어디서 불러도 순환 import 가 없다.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Set

CRYPTO_BS_IDS = frozenset({
    "CRYPTO-BS-001", "CRYPTO-BS-002", "CRYPTO-BS-003",
    "CRYPTO-BS-004", "CRYPTO-BS-005", "CRYPTO-BS-006",
})

# 정본(CRYPTO-BS) → 같은 (파일, 줄)에서 자리를 내주는 기존 룰 ID
SUPERSEDED_ON_SAME_LINE: Dict[str, Set[str]] = {
    # ECB — CRYPTO-BS-001 이 넓고(CRITICAL) ULTRA-CRYPTO-002(HIGH)와 같은 줄을 맡는다
    "CRYPTO-BS-001": {"ULTRA-CRYPTO-002"},
    # 하드코딩 키·IV·nonce — ULTRA-CRYPTO-003·KISA-2-02·KISA-2-05·ULTRA-AUTH-001 의 키 자리
    "CRYPTO-BS-002": {
        "ULTRA-CRYPTO-003", "KR-GOV-KISA-2-02-HARDCODED-KEY",
        "KR-GOV-KISA-2-05-PLAINTEXT-001", "ULTRA-AUTH-001",
    },
    # 인증 없는 암호화(무결성 누락) — 새 자리라 겹치는 기존 룰 없음
    "CRYPTO-BS-003": set(),
    # 취약 비밀번호 해시 — 약한 해시 룰들의 비밀번호 자리
    "CRYPTO-BS-004": {
        "ULTRA-CRYPTO-001", "KR-GOV-KISA-2-01-CRYPTO-WEAK",
        "KR-GOV-KISA-2-04-CRYPTO-001",
        "GO-SEC-004", "CS-SEC-002", "RB-SEC-008",
    },
    # 비암호 난수 — 난수 룰들의 비밀 문맥 자리
    "CRYPTO-BS-005": {
        "ULTRA-CRYPTO-006", "KR-GOV-KISA-2-03-RAND-WEAK",
        "KR-GOV-KISA-2-09-RAND-001",
    },
    # TLS·인증서 검증 해제 — TLS/JWT/Go TLS 룰의 같은 줄
    "CRYPTO-BS-006": {
        "ULTRA-TLS-001", "KR-GOV-KISA-2-17-JWT-001", "GO-SEC-006",
    },
}

# 기존 룰 → 그 룰에게 자리를 요구하는 정본 집합(역색인)
_BY_LEGACY: Dict[str, Set[str]] = {}
for _canon, _legacy_ids in SUPERSEDED_ON_SAME_LINE.items():
    for _lid in _legacy_ids:
        _BY_LEGACY.setdefault(_lid, set()).add(_canon)


def _field(finding, name: str, default=None):
    if isinstance(finding, dict):
        return finding.get(name, default)
    return getattr(finding, name, default)


def dedupe_findings(findings: Iterable) -> List:
    """같은 (파일, 줄, 룰) 은 한 번만, 같은 (파일, 줄)의 기존 룰 보고는 정본이 있으면 내린다.

    * finding 은 dict 또는 `.rule_id`/`.filepath`/`.line` 속성을 가진 객체 모두 받는다.
    * 반환은 입력 순서를 유지한다.
    """
    items = list(findings)

    # 1) 정본(CRYPTO-BS) 이 보고한 (파일, 줄) → 그 줄의 정본 룰 ID 집합
    canon_by_loc: Dict[tuple, Set[str]] = {}
    for f in items:
        rid = _field(f, "rule_id", "") or ""
        if rid in CRYPTO_BS_IDS:
            loc = (_field(f, "filepath", ""), _field(f, "line", 0))
            canon_by_loc.setdefault(loc, set()).add(rid)

    # 2) 순서 유지 + 같은 (파일, 줄, 룰) 1건 + 정본이 있는 줄의 기존 룰 양보
    seen = set()
    out = []
    for f in items:
        rid = _field(f, "rule_id", "") or ""
        loc = (_field(f, "filepath", ""), _field(f, "line", 0))
        key = (loc[0], loc[1], rid)
        if key in seen:
            continue
        seen.add(key)
        if rid in _BY_LEGACY and (_BY_LEGACY[rid] & canon_by_loc.get(loc, set())):
            continue
        out.append(f)
    return out
