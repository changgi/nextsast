#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Ghidra × NextSAST Step 2 보정 룰 — 심볼명·문자열 기반 위험 동작 '후보' 탐지.

배경 (run 52757055880 ANALYSIS.md §4 보정 ①·②):
  static-pie/musl Rust 바이너리는 .dynsym/.dynstr 이 비어 있어(임포트 0/0)
  임포트 기반 위험 API 룰(BIN-CMD-001 · BIN-MEM-001)이 구조적으로 침묵한다.
  이 모듈은 Ghidra 가 뽑은 심볼/함수명과 바이너리 파일 안의 출력 가능 문자열에서
  위험 동작 '후보'(명령 실행 · 역직렬화 · unsafe 메모리 · 네트워크 · 직렬화 ·
  약한 암호 · SQL · 내장 자격증명)를 찾는 보정 룰을 순수 Python 으로 정의한다.

원칙:
  * 이 모듈은 바이너리를 실행하지 않는다 — 파일 바이트 읽기와 정규식 매칭만 한다.
  * 심볼/문자열 매칭은 '도달성(reachability) 미계산' 후보이므로 finding 에
    ``candidate: true`` 를 붙이고, 게이트 정책(gate_policy.json)이
    ``candidate_rules_blocking: false`` 인 동안에는 차단하지 않는다(검토용).
  * Rust 표준 라이브러리(`std::` · `core::` · `alloc::` …) 심볼은 후보 매칭에서
    제외한다 — `core::cell::UnsafeCell` · `std::fs::system::read_from` 처럼
    흔한 오탐원이기 때문이다(실측: rattle 심볼 524개 중 키워드 히트 15개 전부
    std 내부이거나 앱 함수명).
  * 완화기법 캘리브레이션(②): 정책의 프로파일별 calibration 으로 심각도를
    내리고(예: rust-static-pie 의 BIN-HARDEN-003/005 -> INFO) HIGH 이상만 차단한다.
"""

from __future__ import annotations

import json
import os
import re

RULES_VERSION = "0.2.0-step2"
POLICY_FILE_NAME = "gate_policy.json"

SEVERITY_ORDER = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
_SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITY_ORDER)}

# ── 문자열 추출 기본 상한 (게이트 정책 limits 와 같은 값) ──
DEFAULT_MIN_STRING_LEN = 6
DEFAULT_MAX_STRING_LEN = 512
DEFAULT_MAX_STRINGS = 200000
MAX_STRING_SCAN_LEN = 1024   # 이보다 긴 출력 가능 런은 매칭하지 않는다(병합된 &str 블롭 잡음 방지)
MAX_MATCHES_PER_RULE = 20
MAX_NAMES_PER_RULE = 10
MAX_STRINGS_PER_RULE = 10

# ── 심볼 필터 ──
# Ghidra 자동 생성 이름(FUN_00101234 …)과 Rust 런타임/맹글드 원문은 매칭 대상이 아니다.
# Ghidra 는 문자열 데이터마다 `s_<문자열 요약>_<hex 주소>` 데이터 라벨을 만든다:
#   s_fatal_runtime_error:_the_System_a_0018441d  (run 52763588511 → BIN-CMD-002 오탐 후보)
#   s_subprocess_00103820                         (rattle hit_count +1)
# 1차 방어는 extract_binary_summary.py 가 데이터 라벨을 후보 스캔(`collected_names`)에서
# 빼는 것이고, 이 패턴은 방어선이다. `system` 키워드 자체는 건드리지 않는다.
AUTO_SYMBOL_RE = re.compile(
    r"^(?:(?:FUN|SUB|LAB|UNK|DAT|EXT_FUN|thunk_FUN|thunk_SUB|Ordinal|switchD|caseD)_|"
    r"s_.+_[0-9a-f]{8,}(?:\.[0-9]+)?$)"
)
RUNTIME_PREFIXES = ("__rust", "rust_", "_ZN", "_RN")
STD_NAMESPACES = frozenset({
    "std", "core", "alloc", "proc_macro", "panic_unwind", "panic_abort",
    "std_detect", "rustc_demangle", "compiler_builtins", "hashbrown",
    "addr2line", "gimli", "object", "miniz_oxide", "memchr", "adler", "adler2",
    "foldhash", "rustc_std_workspace_core", "rustc_std_workspace_alloc",
})

# ── 보정 룰 표 (설계안 §4.5 카탈로그를 잇는 후보 룰) ──
# symbol_pattern 은 normalize_symbol() 결과(소문자 · camelCase 분리 · :: 경로 유지)에,
# string_pattern 은 파일에서 뽑은 출력 가능 문자열에 적용한다.
RISK_RULES = (
    {
        "rule_id": "BIN-CMD-002",
        "category": "command_execution",
        "title": "명령 실행 지표(심볼·문자열)",
        "cwe": "CWE-78",
        "severity": "HIGH",
        "confidence": "medium",
        "symbol_pattern": re.compile(
            r"(?:^|::|_)(?:system|subprocess|popen|exec|execve|execv|execvp|execvpe|execl|"
            r"execlp|execle|fexecve|posix_spawn|posix_spawnp|shell_exec|cmd_exec|"
            r"command_new|createprocess[aw]?|winexec|shellexecute[aw]?)(?:$|::|_)"
        ),
        "string_pattern": re.compile(
            r"(?:subprocess\.(?:Popen|run|call|check_output|check_call|getstatusoutput|"
            r"getoutput)\(|os\.(?:system|popen)\(|shell\s*=\s*True\b|Command::new\(|"
            r"CreateProcess[AW]?\(|WinExec\(|ShellExecute[AW]?\(|"
            r"(?:^|[^A-Za-z0-9_])system\s*\()"
        ),
    },
    {
        "rule_id": "BIN-DESER-001",
        "category": "deserialization",
        "title": "안전하지 않은 역직렬화 지표",
        "cwe": "CWE-502",
        "severity": "HIGH",
        "confidence": "medium",
        "symbol_pattern": re.compile(
            r"(?:^|::|_)(?:pickle|pickle_load|pickle_loads|yaml_load|unsafe_deserialize|"
            r"insecure_deserialize|objectinputstream|read_object)(?:$|::|_)"
        ),
        "string_pattern": re.compile(
            r"(?:^|[^A-Za-z0-9_])(?:_?c?pickle\.loads?\(|yaml\.load\(|marshal\.loads?\(|"
            r"jsonpickle\.decode\(|ObjectInputStream\b)"
        ),
    },
    {
        "rule_id": "BIN-MEM-002",
        "category": "memory_unsafe",
        "title": "unsafe 메모리 접근 지표",
        "cwe": "CWE-119",
        "severity": "MEDIUM",
        "confidence": "low",
        "symbol_pattern": re.compile(
            r"(?:^|::|_)(?:unsafe|unsafe_block|transmute|from_raw_parts|get_unchecked|"
            r"get_unchecked_mut|ptr_read|ptr_write)(?:$|::|_)"
        ),
        "string_pattern": None,
    },
    {
        "rule_id": "BIN-NET-001",
        "category": "network",
        "title": "네트워크 I/O 지표",
        "cwe": "CWE-319",
        "severity": "LOW",
        "confidence": "low",
        "symbol_pattern": re.compile(
            r"(?:^|::|_)(?:tcp_stream|tcp_listener|udp_socket|reqwest|hyper|ureq|"
            r"curl_easy|http_client|connect_tcp|sock_connect|tls_connect|"
            r"danger_accept_invalid_certs)(?:$|::|_)"
        ),
        "string_pattern": re.compile(
            r"(?:http://[A-Za-z0-9][A-Za-z0-9.:-]{3,}|danger_accept_invalid_certs|"
            r"CURLOPT_SSL_VERIFYPEER\s*,\s*0\b|verify\s*=\s*False\b)"
        ),
    },
    {
        "rule_id": "BIN-SER-001",
        "category": "serialization",
        "title": "직렬화 라이브러리 지표",
        "cwe": "CWE-502",
        "severity": "INFO",
        "confidence": "low",
        "symbol_pattern": re.compile(
            r"(?:^|::|_)(?:serde|serde_json|serde_yaml|bincode|borsh|postcard|"
            r"rmp_serde|prost|flatbuffers|ciborium)(?:$|::|_)"
        ),
        "string_pattern": None,
    },
    {
        "rule_id": "BIN-CRYPTO-003",
        "category": "crypto_weak",
        "title": "약한 암호·난수 지표",
        "cwe": "CWE-327",
        "severity": "MEDIUM",
        "confidence": "medium",
        "symbol_pattern": re.compile(
            r"(?:^|::|_)(?:md5|sha1|sha_1|weak_random|weak_rng|insecure_random|rc4|"
            r"des_encrypt|ecb_encrypt)(?:$|::|_)"
        ),
        "string_pattern": re.compile(
            r"(?:hashlib\.(?:md5|sha1)\(|hashlib\.new\(\s*[\"'](?:md5|sha1)[\"']|"
            r"createHash\(\s*[\"'](?:md5|sha1)[\"']|MD5\s*\(|SHA1\s*\()"
        ),
    },
    {
        "rule_id": "BIN-SQL-001",
        "category": "sql",
        "title": "SQL 구문 지표",
        "cwe": "CWE-89",
        "severity": "MEDIUM",
        "confidence": "low",
        "symbol_pattern": re.compile(
            r"(?:^|::|_)(?:select_from_users|sql_query|raw_sql|sql_concat|"  # nextsast:ignore ULTRA-LOG-002 — 탐지 패턴 표(지식베이스, 실행 SQL 아님)
            r"execute_query|unsanitized_sql)(?:$|::|_)"
        ),
        "string_pattern": re.compile(r"(?:^|[^A-Za-z])SELECT\s+[^\x00;]{0,60}\bFROM\b"),
    },
    {
        "rule_id": "BIN-SECRET-001",
        "category": "secret",
        "title": "내장 자격증명 지표",
        "cwe": "CWE-798",
        "severity": "HIGH",
        "confidence": "low",
        "symbol_pattern": re.compile(
            r"(?:^|::|_)(?:secret_ctx|hardcoded_secret|embedded_secret|"
            r"api_key_literal)(?:$|::|_)"
        ),
        "string_pattern": re.compile(
            r"(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9]{20,}|"
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
        ),
    },
)

# ── Rust 툴체인 식별(프로파일 선택용) ──
RUST_STRING_MARKERS = (
    (re.compile(r"/rustc/[0-9a-f]{16,}/library/"), "rustc-path"),
    (re.compile(r"/cargo/registry/"), "cargo-registry-path"),
    (re.compile(r"rustc version \d"), "rustc-version-string"),
)
RUST_DEMANGLED_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*::[A-Za-z0-9_:<>()-]+$")


# ──────────────────────────────────────────────────────────────────────────────
# 심볼 정규화 · 매칭
# ──────────────────────────────────────────────────────────────────────────────
def normalize_symbol(name):
    """Rust 심볼 경로 → 소문자 · camelCase 분리 · `::` 유지 형태.

    ``nextsast_rattle::has_pickle_load.thunk`` → ``nextsast_rattle::has_pickle_load``
    ``TcpStream::connect`` → ``tcp_stream::connect``
    """
    text = (name or "").strip()
    for suffix in (".thunk", ".cold", ".part", ".llvm"):
        if text.endswith(suffix):
            text = text[: -len(suffix)]
    parts = []
    for part in text.split("::"):
        part = part.replace("-", "_")
        part = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", part)
        parts.append(part.lower())
    return "::".join(parts)


def symbol_is_analyzable(name):
    """후보 매칭에 쓸 심볼인가 — 자동 생성 이름 · 런타임 · std/crate 네임스페이스 제외."""
    if not name or AUTO_SYMBOL_RE.match(name):
        return False
    if name.startswith(RUNTIME_PREFIXES):
        return False
    if "::" in name and name.split("::", 1)[0] in STD_NAMESPACES:
        return False
    return True


def match_symbol_candidates(name):
    """심볼명 1개 → [(rule_dict, matched_text), …]."""
    if not symbol_is_analyzable(name):
        return []
    norm = normalize_symbol(name)
    hits = []
    for rule in RISK_RULES:
        found = rule["symbol_pattern"].search(norm)
        if found:
            hits.append((rule, found.group(0).strip(":_")))
    return hits


def match_string_candidates(text):
    """출력 가능 문자열 1개 → [(rule_dict, matched_text), …]."""
    if not text or len(text) > MAX_STRING_SCAN_LEN:
        return []
    hits = []
    for rule in RISK_RULES:
        pattern = rule["string_pattern"]
        if pattern is None:
            continue
        found = pattern.search(text)
        if found:
            hits.append((rule, found.group(0).strip()))
    return hits


def scan_risk_candidates(symbol_names, strings):
    """심볼·문자열을 훑어 룰별 후보 항목 목록을 만든다(상한 있음)."""
    agg = {}

    def _entry(rule):
        item = agg.get(rule["rule_id"])
        if item is None:
            item = {
                "rule_id": rule["rule_id"],
                "category": rule["category"],
                "title": rule["title"],
                "cwe": rule["cwe"],
                "severity": rule["severity"],
                "confidence": rule["confidence"],
                "basis": [],
                "hit_count": 0,
                "matches": [],
                "symbol_names": [],
                "string_samples": [],
            }
            agg[rule["rule_id"]] = item
        return item

    def _record(rule, matched, basis, name=None, text=None):
        item = _entry(rule)
        if basis not in item["basis"]:
            item["basis"].append(basis)
        item["hit_count"] += 1
        if matched and matched not in item["matches"] and len(item["matches"]) < MAX_MATCHES_PER_RULE:
            item["matches"].append(matched)
        if name is not None and name not in item["symbol_names"] and len(item["symbol_names"]) < MAX_NAMES_PER_RULE:
            item["symbol_names"].append(name)
        if text is not None and text not in item["string_samples"] and len(item["string_samples"]) < MAX_STRINGS_PER_RULE:
            item["string_samples"].append(text[:120])

    seen_symbols = set()
    for name in symbol_names or ():
        if not name or name in seen_symbols:
            continue
        seen_symbols.add(name)
        for rule, matched in match_symbol_candidates(name):
            _record(rule, matched, "symbol", name=name)

    seen_strings = set()
    for text in strings or ():
        if not text or text in seen_strings:
            continue
        seen_strings.add(text)
        for rule, matched in match_string_candidates(text):
            _record(rule, matched, "string", text=text)

    return [agg[key] for key in sorted(agg)]


# ──────────────────────────────────────────────────────────────────────────────
# 문자열 추출 (파일 바이트만 읽음 · 실행 없음)
# ──────────────────────────────────────────────────────────────────────────────
_PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e]{%d,}")


def extract_printable_strings(path, min_len=DEFAULT_MIN_STRING_LEN,
                              max_len=DEFAULT_MAX_STRING_LEN,
                              max_strings=DEFAULT_MAX_STRINGS,
                              max_read_bytes=64 * 1024 * 1024):
    """ELF 파일의 출력 가능 ASCII 런(길이 ≥ min_len)을 뽑는다 — `strings -n` 동치.

    병합된 &str 리터럴처럼 긴 런은 max_len 에서 자른다. 중복은 순서를 지켜 제거하고
    max_strings 에서 멈춘다. 실패는 OSError 로 올린다(호출자가 coverage.skipped 에 기록).
    """
    with open(path, "rb") as fh:
        data = fh.read(max_read_bytes + 1)
    truncated = len(data) > max_read_bytes
    if truncated:
        data = data[:max_read_bytes]
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % max(1, min_len))
    out = []
    seen = set()
    for found in pattern.finditer(data):
        raw = found.group(0)
        text = raw[:max_len].decode("ascii", "replace")
        if text in seen:
            continue
        seen.add(text)
        out.append(text)
        if len(out) >= max_strings:
            break
    return out


# ──────────────────────────────────────────────────────────────────────────────
# 툴체인 식별
# ──────────────────────────────────────────────────────────────────────────────
def detect_toolchain(strings, symbol_names, kind=None):
    """문자열·심볼에서 Rust 여부와 프로파일을 판정한다.

    돌려주는 값: ``{"profile", "rust", "evidence", "kind"}``
      * nextsast-rust(스트립)  → 문자열 `/rustc/<hash>/library/…` · `/cargo/registry/…`
      * nextsast_rattle(심볼) → 디맹글드 Rust 심볼 경로(`nextsast_rattle::…`)
    """
    evidence = []
    sample = list(strings or ())[:50000]
    for regex, label in RUST_STRING_MARKERS:
        for text in sample:
            if regex.search(text):
                evidence.append(label)
                break
    for name in symbol_names or ():
        if name and "::" in name and RUST_DEMANGLED_RE.match(name) and not AUTO_SYMBOL_RE.match(name):
            evidence.append("demangled-rust-symbols")
            break
    rust = bool(evidence)
    if rust and kind in ("static-pie", "static"):
        profile = "rust-static-pie"
    elif rust:
        profile = "rust-dynamic"
    else:
        profile = "default"
    return {"profile": profile, "rust": rust, "evidence": evidence, "kind": kind}


# ──────────────────────────────────────────────────────────────────────────────
# 정책 · 캘리브레이션 · 게이트 판정
# ──────────────────────────────────────────────────────────────────────────────
def load_policy(path=None):
    """gate_policy.json 을 읽는다(기본: 이 모듈과 같은 디렉터리)."""
    if path is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), POLICY_FILE_NAME)
    with open(path, "r", encoding="utf-8") as fh:
        policy = json.load(fh)
    if not isinstance(policy, dict) or "block_threshold" not in policy:
        raise ValueError("gate policy 형식이 아닙니다: %s" % path)
    return policy


def severity_rank(severity):
    return _SEVERITY_RANK.get(str(severity or "").upper(), -1)


def calibrate_findings(findings, profile, policy, threshold=None):
    """정책 프로파일로 심각도·차단 여부를 정한다(멱등 — base_severity 를 기준으로 계산).

    * 프로파일 calibration 이 심각도를 '내릴 때'만 적용한다(올리지 않음).
    * 심볼/문자열 후보(candidate)는 정책이 허용하지 않는 한 차단하지 않는다.
    * ``blocking = severity >= threshold`` (기본 HIGH) 이고 위 예외를 뺀 것.
    """
    limit = str(threshold or policy.get("block_threshold") or "HIGH").upper()
    profiles = policy.get("profiles") or {}
    cal_map = (profiles.get(profile) or {}).get("calibration") or {}
    default_cal = (profiles.get("default") or {}).get("calibration") or {}
    candidates_block = bool(policy.get("candidate_rules_blocking", False))

    calibrated = []
    blocking_total = 0
    for raw in findings or ():
        item = dict(raw)
        base = str(item.get("base_severity") or item.get("severity") or "INFO").upper()
        item["base_severity"] = base
        rule_id = item.get("rule_id", "")
        cal = cal_map.get(rule_id) or default_cal.get(rule_id)
        effective = base
        record = None
        if cal is not None:
            target = str(cal.get("severity") or base).upper()
            if severity_rank(target) <= severity_rank(base):
                effective = target
                record = {
                    "policy_id": policy.get("policy_id"),
                    "profile": profile,
                    "from_severity": base,
                    "to_severity": target,
                    "reason": cal.get("reason", ""),
                }
        item["severity"] = effective
        item["calibrated"] = record
        if item.get("candidate") and not candidates_block:
            blocking = False
        elif cal is not None and cal.get("blocking") is False:
            blocking = False
        else:
            blocking = severity_rank(effective) >= severity_rank(limit)
        item["blocking"] = blocking
        if blocking:
            blocking_total += 1
        calibrated.append(item)
    return calibrated, {"blocking_total": blocking_total, "threshold": limit}


def evaluate_summary(summary, policy, profile=None, threshold=None):
    """요약 JSON 1개를 게이트 관점으로 판정한다 → (finding 목록, 결과 dict)."""
    resolved = profile or (summary.get("toolchain") or {}).get("profile") or "default"
    findings, meta = calibrate_findings(summary.get("findings") or (), resolved, policy, threshold)
    blocking = [f for f in findings if f.get("blocking")]
    candidates = [f for f in findings if f.get("candidate")]
    advisories = [
        f for f in findings
        if not f.get("blocking") and not f.get("candidate")
        and severity_rank(f.get("severity")) >= severity_rank("LOW")
    ]
    coverage = [f for f in findings if f.get("rule_id") == "BIN-COVERAGE-001"]
    result = {
        "profile": resolved,
        "threshold": meta["threshold"],
        "verdict": "block" if blocking else ("incomplete" if coverage else "pass"),
        "blocking_total": len(blocking),
        "advisory_total": len(advisories),
        "candidate_total": len(candidates),
        "coverage_total": len(coverage),
        "blocking": blocking,
        "calibrated_total": sum(1 for f in findings if f.get("calibrated")),
        "by_severity": {},
    }
    for f in findings:
        sev = f.get("severity", "INFO")
        result["by_severity"][sev] = result["by_severity"].get(sev, 0) + 1
    return findings, result
