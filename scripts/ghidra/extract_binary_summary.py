#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Ghidra 12.2 PyGhidra post-script — NextSAST binary summary (Step 2 · 0.2.0).

Run inside Ghidra headless (PyGhidra 3.2.0, CPython 3) as::

    -scriptPath <repo>/scripts/ghidra
    -postScript extract_binary_summary.py <out.json> [out.md]

It reads the analyzed program through the Ghidra API (functions, symbols,
external imports, memory blocks) and the ELF header of the imported file
(PIE / NX / RELRO / RWX / interpreter), then writes a ``nextsast.binary.v1``
JSON summary plus an optional Markdown summary.

Step 2 adds (see deliverables/ghidra-nextsast-spike/run-52757055880/ANALYSIS.md §4):
  * symbol/string based risk-candidate rules (binary_risk_rules.py) — static-pie
    Rust has 0/0 dynamic imports, so import-based API rules stay silent;
  * Rust toolchain profiling + hardening calibration via gate_policy.json
    (BIN-HARDEN-003/005 -> INFO for rust-static-pie; only HIGH+ blocks);
  * every finding carries ``base_severity`` · ``severity`` · ``blocking`` ·
    ``basis`` · ``candidate`` · ``calibrated``, plus a ``gate`` summary block.

Safety constraints (ghidra-nextsast-integration-design.md §4.3):
  * never executes the analyzed binary;
  * reads only the imported file and the Ghidra program;
  * writes only the output paths given as script arguments;
  * makes no network calls.

PyGhidra executes this file with ``__name__ == "__main__"`` and exposes the
GhidraScript helpers (``currentProgram``, ``getScriptArgs``,
``analysisTimeoutOccurred``) through the module globals.  They are fetched
through ``_injected()`` so the module stays pyflakes-clean and can be
imported and unit-tested with plain CPython.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import sys
import time
from datetime import datetime, timezone

try:  # 같은 디렉터리의 보정 룰 모듈
    import binary_risk_rules as risk_rules
except ImportError:  # PyGhidra 는 스크립트 디렉터리를 sys.path 에 넣지 않을 수 있다
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import binary_risk_rules as risk_rules

SCHEMA = "nextsast.binary.v1"
SCRIPT_VERSION = "0.2.0-step2"
SPIKE_NAME = "ghidra-nextsast-step2"

# Limits keep the JSON/Markdown artifact bounded even on large binaries.
MAX_LIST = 300          # per-list cap for imports / symbols
MAX_DANGER_ITEMS = 200  # cap for dangerous_api entries
MAX_ADDRESSES = 5       # addresses kept per dangerous API hit
MAX_BLOCKS = 128        # memory blocks written to JSON
MAX_SAMPLES = 50        # function name samples
MAX_COLLECTED_NAMES = 50000  # unique symbol/function names fed to the risk rules

# ── Rule subset for the Step 1 spike (mirrors rules/binary_rules.py draft §4.5) ──
DANGEROUS_API_RULES = (
    {
        "rule_id": "BIN-CMD-001",
        "cwe": "CWE-78",
        "severity": "HIGH",
        "label": "command execution API",
        "pattern": re.compile(
            r"^(?:__)?(system|popen|execve|execv|execvp|execvpe|execl|execlp|execle|"
            r"fexecve|posix_spawn|posix_spawnp|CreateProcessA|CreateProcessW|"
            r"ShellExecuteA|ShellExecuteW|WinExec)$"
        ),
    },
    {
        "rule_id": "BIN-MEM-001",
        "cwe": "CWE-120",
        "severity": "MEDIUM",
        "label": "unbounded memory/string API",
        "pattern": re.compile(
            r"^(?:__)?(strcpy|strcat|sprintf|vsprintf|gets|scanf|sscanf|fscanf|"
            r"memcpy|alloca)$"
        ),
    },
)

# FORTIFY_SOURCE wrappers: __strcpy_chk, __memcpy_chk, __snprintf_chk, ...
FORTIFY_RE = re.compile(r"^__(?:[A-Za-z0-9_]+)_chk$")
CANARY_SYMBOLS = ("__stack_chk_fail", "__stack_chk_guard", "__security_cookie")
# Ghidra auto-generated names (FUN_00101234, thunk_FUN_..., SUB_..., ...).
DEFAULT_FUNCTION_RE = re.compile(
    r"^(?:FUN|SUB|LAB|UNK|DAT|EXT_FUN|thunk_FUN|thunk_SUB|Ordinal|switchD|caseD)_"
)

# ── ELF constants (ELF64 little-endian only for the spike) ──
ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_EXEC = 2
ET_DYN = 3
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4
DT_NULL = 0
DT_BIND_NOW = 24
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
ELF_MACHINES = {
    0x03: "x86",
    0x08: "mips",
    0x14: "ppc",
    0x28: "arm",
    0x3E: "x86-64",
    0xB7: "aarch64",
    0xF3: "riscv",
    0x102: "loongarch",
}
ELF_TYPES = {0: "ET_NONE", 1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}


# ──────────────────────────────────────────────────────────────────────────────
# Small utilities
# ──────────────────────────────────────────────────────────────────────────────
def _injected(name):
    """Return a GhidraScript-injected global (PyGhidra), or None outside Ghidra."""
    try:
        return globals()[name]
    except KeyError:
        return None


def _s(value, default=""):
    """Java object → str, tolerating JPype strings/Address/void and None."""
    if value is None:
        return default
    to_string = getattr(value, "toString", None)
    if callable(to_string):
        try:
            return str(to_string())
        except Exception:  # noqa: BLE001 - a broken toString() must not kill the run
            pass
    text = str(value)
    return default if text in ("None", "null") else text


def _arg(value, default=0):
    """Coerce a Java numeric return value to a Python int."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _addr_int(text):
    """Ghidra 주소 문자열('0x18441d' · '0018441d') → int. 해석 불가면 None."""
    raw = (text or "").strip()
    if not raw:
        return None
    if raw.lower().startswith("0x"):
        raw = raw[2:]
    try:
        return int(raw, 16)
    except ValueError:
        return None


def sha256_file(path, chunk_size=1 << 20):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _package_version(dist_name):
    try:
        import importlib.metadata as metadata
        return metadata.version(dist_name)
    except Exception:  # noqa: BLE001 - metadata may be missing outside the venv
        return None


def _ghidra_version():
    """Read application.version from $GHIDRA_INSTALL_DIR/Ghidra/application.properties."""
    install_dir = os.environ.get("GHIDRA_INSTALL_DIR", "")
    props = os.path.join(install_dir, "Ghidra", "application.properties")
    try:
        with open(props, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("application.version="):
                    return line.split("=", 1)[1].strip()
    except OSError:
        return None
    return None


def _script_sha256():
    try:
        return sha256_file(os.path.abspath(__file__))
    except (OSError, NameError):
        return None


# ──────────────────────────────────────────────────────────────────────────────
# ELF header hardening facts (pure Python; no Ghidra API needed)
# ──────────────────────────────────────────────────────────────────────────────
def parse_elf_hardening(path):
    """Parse ELF64 LE header/program headers/dynamic tags → hardening facts.

    Returns ``{"available": False, "reason": ...}`` for non-ELF or unsupported
    ELF variants so a missing fact never turns into a fake "clean" result.
    """
    if not path or not os.path.isfile(path):
        return {"available": False, "reason": "file not readable"}
    try:
        with open(path, "rb") as fh:
            ident = fh.read(16)
            if len(ident) < 16 or ident[:4] != ELF_MAGIC:
                return {"available": False, "reason": "not an ELF file"}
            ei_class, ei_data = ident[4], ident[5]
            if ei_class != ELFCLASS64 or ei_data != ELFDATA2LSB:
                return {
                    "available": False,
                    "reason": "unsupported ELF class/endianness (spike parses ELF64 LE only)",
                }
            header = fh.read(48)
            (
                e_type,
                e_machine,
                _e_version,
                _e_entry,
                e_phoff,
                _e_shoff,
                _e_flags,
                _e_ehsize,
                e_phentsize,
                e_phnum,
                _e_shentsize,
                _e_shnum,
                _e_shstrndx,
            ) = struct.unpack("<HHIQQQIHHHHHH", header[:48])

            if e_phentsize != 56 or e_phnum > 4096:
                return {"available": False, "reason": "unexpected ELF program header table"}

            fh.seek(e_phoff)
            ph_raw = fh.read(e_phentsize * e_phnum)
            phdrs = []
            for index in range(e_phnum):
                offset = index * e_phentsize
                if offset + 56 > len(ph_raw):
                    break
                (
                    p_type,
                    p_flags,
                    p_offset,
                    _p_vaddr,
                    _p_paddr,
                    p_filesz,
                    _p_memsz,
                    _p_align,
                ) = struct.unpack("<IIQQQQQQ", ph_raw[offset:offset + 56])
                phdrs.append((p_type, p_flags, p_offset, p_filesz))

            has_interp = any(p[0] == PT_INTERP for p in phdrs)
            has_dynamic = any(p[0] == PT_DYNAMIC for p in phdrs)
            stack_ph = next((p for p in phdrs if p[0] == PT_GNU_STACK), None)
            gnu_stack_present = stack_ph is not None
            gnu_stack_exec = bool(stack_ph[1] & PF_X) if stack_ph is not None else False
            # Missing PT_GNU_STACK means the kernel falls back to an executable stack.
            nx = gnu_stack_present and not gnu_stack_exec
            gnu_relro_present = any(p[0] == PT_GNU_RELRO for p in phdrs)
            rwx_segments = sum(
                1
                for p in phdrs
                if p[0] == PT_LOAD and (p[1] & PF_R) and (p[1] & PF_W) and (p[1] & PF_X)
            )

            bind_now = False
            dynamic_ph = next((p for p in phdrs if p[0] == PT_DYNAMIC), None)
            if dynamic_ph is not None and dynamic_ph[3] > 0:
                fh.seek(dynamic_ph[2])
                dyn_raw = fh.read(min(dynamic_ph[3], 65536))
                for offset in range(0, len(dyn_raw) - 15, 16):
                    d_tag, d_val = struct.unpack("<qQ", dyn_raw[offset:offset + 16])
                    if d_tag == DT_NULL:
                        break
                    if d_tag == DT_BIND_NOW:
                        bind_now = True
                    elif d_tag == DT_FLAGS and (d_val & DF_BIND_NOW):
                        bind_now = True
                    elif d_tag == DT_FLAGS_1 and (d_val & DF_1_NOW):
                        bind_now = True

            if gnu_relro_present and bind_now:
                relro = "full"
            elif gnu_relro_present:
                relro = "partial"
            else:
                relro = "none"

            if e_type == ET_DYN:
                kind = "pie" if has_interp else "static-pie"
            elif e_type == ET_EXEC:
                kind = "exec" if has_interp else "static"
            else:
                kind = ELF_TYPES.get(e_type, "ET_%d" % e_type)

            return {
                "available": True,
                "class": "ELF64",
                "endian": "LE",
                "machine": ELF_MACHINES.get(e_machine, "0x%x" % e_machine),
                "elf_type": ELF_TYPES.get(e_type, "0x%x" % e_type),
                "kind": kind,
                "interp": has_interp,
                "dynamic": has_dynamic,
                "pie": e_type == ET_DYN,
                "nx": nx,
                "gnu_stack_present": gnu_stack_present,
                "gnu_stack_exec": gnu_stack_exec,
                "gnu_relro_present": gnu_relro_present,
                "bind_now": bind_now,
                "relro": relro,
                "rwx_segments": rwx_segments,
                "phnum": e_phnum,
            }
    except (OSError, struct.error) as exc:
        return {"available": False, "reason": "ELF parse error: %s" % exc}


# ──────────────────────────────────────────────────────────────────────────────
# Pure findings helpers
# ──────────────────────────────────────────────────────────────────────────────
def finding(rule_id, severity, cwe, message, evidence, confidence,
            address=None, function=None, basis="unknown", candidate=False):
    return {
        "rule_id": rule_id,
        "severity": severity,
        "base_severity": severity,
        "cwe": cwe,
        "message": message,
        "address": address,
        "function": function,
        "evidence": evidence,
        "confidence": confidence,
        "basis": basis,
        "candidate": bool(candidate),
        "blocking": False,
        "calibrated": None,
    }


def match_dangerous_api(name):
    """Return (rule, api) when a symbol/function name matches a dangerous API."""
    for rule in DANGEROUS_API_RULES:
        found = rule["pattern"].match(name)
        if found:
            return rule, found.group(1)
    return None, None


class NameCollector:
    """Aggregates hardening symbol facts and dangerous-API hits from names."""

    def __init__(self):
        self.canary = False
        self.fortify_symbols = []
        self.danger = {}
        self.names_seen = 0

    def observe(self, name, source, address):
        if not name:
            return
        self.names_seen += 1
        if name in CANARY_SYMBOLS:
            self.canary = True
        if FORTIFY_RE.match(name) and name not in self.fortify_symbols:
            if len(self.fortify_symbols) < 50:
                self.fortify_symbols.append(name)
        rule, api = match_dangerous_api(name)
        if rule is None:
            return
        key = (rule["rule_id"], api)
        entry = self.danger.get(key)
        if entry is None:
            if len(self.danger) >= MAX_DANGER_ITEMS:
                return
            entry = {
                "api": api,
                "rule_id": rule["rule_id"],
                "cwe": rule["cwe"],
                "severity": rule["severity"],
                "sources": set(),
                "symbol_names": [],
                "addresses": [],
                "hit_count": 0,
            }
            self.danger[key] = entry
        entry["hit_count"] += 1
        entry["sources"].add(source)
        if name not in entry["symbol_names"] and len(entry["symbol_names"]) < 10:
            entry["symbol_names"].append(name)
        if address and address not in entry["addresses"] and len(entry["addresses"]) < MAX_ADDRESSES:
            entry["addresses"].append(address)

    def danger_list(self):
        items = []
        for key in sorted(self.danger):
            entry = self.danger[key]
            items.append({
                "api": entry["api"],
                "rule_id": entry["rule_id"],
                "cwe": entry["cwe"],
                "severity": entry["severity"],
                "sources": sorted(entry["sources"]),
                "symbol_names": list(entry["symbol_names"]),
                "addresses": list(entry["addresses"]),
                "hit_count": entry["hit_count"],
            })
        return items


# ──────────────────────────────────────────────────────────────────────────────
# Ghidra program → summary
# ──────────────────────────────────────────────────────────────────────────────
def _collect_program(program, collector):
    """Walk the Ghidra program objects with a NameCollector; returns stats dict."""
    skipped = []
    stats = {
        "symbols_total": 0,
        "functions_total": 0,
        "named_functions": 0,
        "external_functions": 0,
        "external_symbols": 0,
        "function_samples": [],
        "blocks": [],
        "rwx_blocks": 0,
        "exec_blocks": 0,
        "collected_names": [],
    }
    collected_names = stats["collected_names"]
    import_functions = []
    import_symbols = []

    # Memory blocks first — 실행 세그먼트 범위를 알아야 후보 스캔에 넣을 심볼을
    # 가릴 수 있다(Ghidra 문자열 데이터 라벨 s_…_<addr> 는 .rodata 에 산다).
    exec_ranges = []
    try:
        blocks = []
        for block in program.getMemory().getBlocks():
            try:
                entry = {
                    "name": _s(block.getName()),
                    "start": _s(block.getStart()),
                    "size": _arg(block.getSize()),
                    "r": bool(block.isRead()),
                    "w": bool(block.isWrite()),
                    "x": bool(block.isExecute()),
                    "initialized": bool(block.isInitialized()),
                }
            except Exception:  # noqa: BLE001
                continue
            blocks.append(entry)
            if entry["r"] and entry["w"] and entry["x"]:
                stats["rwx_blocks"] += 1
            if entry["x"]:
                stats["exec_blocks"] += 1
                start_value = _addr_int(entry["start"])
                if start_value is not None and entry["size"] > 0:
                    exec_ranges.append((start_value, start_value + entry["size"]))
        stats["blocks"] = blocks[:MAX_BLOCKS]
    except Exception as exc:  # noqa: BLE001
        skipped.append("memory: %s" % exc)

    def _in_exec(address):
        value = _addr_int(address)
        if value is None:
            return False
        return any(lo <= value < hi for lo, hi in exec_ranges)

    def _is_candidate_symbol(name, address, external=False, is_function=False):
        """후보 스캔(collected_names)에 넣을 이름인가.

        Ghidra 는 문자열 데이터마다 ``s_<문자열 요약>_<hex 주소>`` 라벨을 만들고
        (run 52763588511: ``s_fatal_runtime_error:_the_System_a_0018441d`` → BIN-CMD-002
        오탐 후보, ``s_subprocess_00103820`` → hit_count 부풀림), 이 라벨은 실제
        코드 심볼이 아니다. 후보 스캔에는 임포트·외부 심볼, 함수 진입점, 실행
        세그먼트 주소의 심볼, ``::`` 포함 디맹글드 이름만 넣는다.
        하드닝 스캔(collector.observe)은 이 필터와 무관하게 모든 이름을 본다.
        """
        if not name:
            return False
        if external or is_function:
            return True
        if "::" in name:
            return True
        return _in_exec(address)

    def _remember(name, address=None, external=False, is_function=False):
        if len(collected_names) >= MAX_COLLECTED_NAMES:
            return
        if _is_candidate_symbol(name, address, external=external, is_function=is_function):
            collected_names.append(name)

    # Functions (defined + external + thunks)
    try:
        function_manager = program.getFunctionManager()
        stats["functions_total"] = _arg(function_manager.getFunctionCount())
        for func in function_manager.getFunctions(True):
            try:
                name = _s(func.getName())
                external = bool(func.isExternal())
                event_point = _s(func.getEntryPoint())
            except Exception:  # noqa: BLE001 - one bad function must not abort the scan
                continue
            if external:
                import_functions.append(name)
                collector.observe(name, "external_function", event_point)
            else:
                if name and not DEFAULT_FUNCTION_RE.match(name):
                    stats["named_functions"] += 1
                    if len(stats["function_samples"]) < MAX_SAMPLES:
                        stats["function_samples"].append(name)
                collector.observe(name, "defined_function", event_point)
            _remember(name, event_point, external=external, is_function=not external)
    except Exception as exc:  # noqa: BLE001
        skipped.append("function_manager: %s" % exc)

    # Symbols (external symbols = imports; all symbols catch labels/objects)
    try:
        symbol_table = program.getSymbolTable()
        stats["symbols_total"] = _arg(symbol_table.getNumSymbols())
        for sym in symbol_table.getExternalSymbols():
            try:
                name = _s(sym.getName())
                address = _s(sym.getAddress())
            except Exception:  # noqa: BLE001
                continue
            import_symbols.append(name)
            collector.observe(name, "external_symbol", address)
            _remember(name, address, external=True)
        for sym in symbol_table.getAllSymbols(True):
            try:
                name = _s(sym.getName())
                address = _s(sym.getAddress())
            except Exception:  # noqa: BLE001
                continue
            collector.observe(name, "symbol", address)
            # 실행 세그먼트 밖의 데이터 라벨(s_…_<addr>, DAT_…)은 후보 스캔에서 뺀다
            _remember(name, address)
    except Exception as exc:  # noqa: BLE001
        skipped.append("symbol_table: %s" % exc)

    unique_functions = sorted(set(name for name in import_functions if name))
    unique_symbols = sorted(set(name for name in import_symbols if name))
    stats["external_functions"] = len(unique_functions)
    stats["external_symbols"] = len(unique_symbols)
    imports = {
        "functions": unique_functions[:MAX_LIST],
        "symbols": unique_symbols[:MAX_LIST],
        "functions_total": len(unique_functions),
        "symbols_total": len(unique_symbols),
        "truncated": len(unique_functions) > MAX_LIST or len(unique_symbols) > MAX_LIST,
    }
    return stats, imports, skipped


def _guess_stripped(stats):
    """Heuristic: no Ghidra-named functions and almost no imports → likely stripped."""
    return bool(stats["named_functions"] == 0 and stats["external_functions"] < 5)


def build_findings(hardening, stats, danger_items, elf, analysis_timed_out, skipped,
                   candidates=None):
    """Turn facts into nextsast.binary.v1 findings (spike subset of §4.5 + Step 2 candidates)."""
    findings = []
    stripped_guess = _guess_stripped(stats)
    symbol_confidence = "low" if stripped_guess else "medium"

    if elf.get("available"):
        if not hardening["pie"]:
            findings.append(finding(
                "BIN-HARDEN-001", "MEDIUM", "CWE-693",
                "PIE/ASLR 미적용 — ELF 타입이 %s (비-PIE)" % elf["elf_type"],
                {"elf_type": elf["elf_type"]}, "high", basis="header",
            ))
        if not hardening["nx"]:
            findings.append(finding(
                "BIN-HARDEN-002", "HIGH", "CWE-693",
                "NX/DEP 미적용 — PT_GNU_STACK 실행 허용 또는 GNU_STACK 세그먼트 없음",
                {
                    "gnu_stack_present": elf["gnu_stack_present"],
                    "gnu_stack_exec": elf["gnu_stack_exec"],
                },
                "high", basis="header",
            ))
        if hardening["relro"] != "full":
            findings.append(finding(
                "BIN-HARDEN-004", "LOW", "CWE-693",
                "RELRO 미적용 또는 부분 RELRO (%s)" % hardening["relro"],
                {
                    "relro": elf["relro"],
                    "gnu_relro_present": elf["gnu_relro_present"],
                    "bind_now": elf["bind_now"],
                },
                "high", basis="header",
            ))
        if hardening["rwx_segments"] > 0:
            findings.append(finding(
                "BIN-PACK-001", "MEDIUM", "CWE-693",
                "RWX 권한의 PT_LOAD 세그먼트 %d개" % hardening["rwx_segments"],
                {"rwx_segments": hardening["rwx_segments"]}, "high", basis="header",
            ))
    else:
        skipped = list(skipped) + ["elf: %s" % elf.get("reason", "unavailable")]

    if not hardening["canary"]:
        findings.append(finding(
            "BIN-HARDEN-003", "MEDIUM", "CWE-693",
            "스택 카나리(__stack_chk_fail) 미적용 (심볼 기준)",
            {
                "import": "__stack_chk_fail",
                "present": False,
                "symbols_scanned": stats["symbols_total"],
                "stripped_guess": stripped_guess,
            },
            symbol_confidence, basis="symbol",
        ))
    if not hardening["fortify"]:
        findings.append(finding(
            "BIN-HARDEN-005", "LOW", "CWE-693",
            "FORTIFY_SOURCE 미적용 — *_chk 심볼 없음",
            {
                "fortify_chk_symbols": 0,
                "symbols_scanned": stats["symbols_total"],
                "stripped_guess": stripped_guess,
            },
            symbol_confidence, basis="symbol",
        ))

    for item in danger_items:
        address = item["addresses"][0] if item["addresses"] else None
        findings.append(finding(
            item["rule_id"], item["severity"], item["cwe"],
            "위험 API 이름 매칭: %s (%s)" % (item["api"], ", ".join(item["sources"])),
            {
                "api": item["api"],
                "sources": item["sources"],
                "symbol_names": item["symbol_names"],
                "hit_count": item["hit_count"],
                "note": "spike: reachability not computed; name match only",
            },
            "medium",
            address=address,
            function=item["api"], basis="import",
        ))

    # Step 2 — 심볼명·문자열 기반 위험 동작 후보(도달성 미계산 · policy 가 차단 여부 결정)
    for item in candidates or ():
        sample_symbols = item.get("symbol_names") or []
        evidence = {
            "category": item.get("category"),
            "basis": list(item.get("basis") or []),
            "matches": list(item.get("matches") or []),
            "symbol_names": sample_symbols,
            "string_samples": list(item.get("string_samples") or []),
            "hit_count": item.get("hit_count", 0),
            "note": "step2 candidate: symbol/string match only; reachability not computed",
        }
        findings.append(finding(
            item["rule_id"], item["severity"], item["cwe"],
            "위험 동작 후보(심볼/문자열, 도달성 미계산): %s" % item.get("title", item["rule_id"]),
            evidence, item.get("confidence", "low"),
            function=sample_symbols[0] if sample_symbols else None,
            basis="+".join(item.get("basis") or []), candidate=True,
        ))

    if analysis_timed_out:
        findings.append(finding(
            "BIN-COVERAGE-001", "INFO", None,
            "Ghidra 분석 타임아웃 — 결과 불완전(공백 명시)",
            {"analysis_timed_out": True}, "high", basis="status",
        ))
    if skipped:
        findings.append(finding(
            "BIN-COVERAGE-001", "INFO", None,
            "일부 항목 수집 실패 — coverage.skipped 참조",
            {"skipped": list(skipped)}, "high", basis="status",
        ))
    return findings


def build_summary(program, executable_path_hint=None, analysis_timed_out=None,
                  extra_skipped=None):
    """Build the nextsast.binary.v1 summary dict from a Ghidra Program object."""
    started = time.time()
    skipped = list(extra_skipped or [])

    exe_path = _s(program.getExecutablePath()) or (executable_path_hint or "")
    name = _s(program.getName()) or (os.path.basename(exe_path) if exe_path else "unknown")
    sha256 = _s(program.getExecutableSHA256()) or None
    size_bytes = None
    if exe_path and os.path.isfile(exe_path):
        try:
            size_bytes = os.path.getsize(exe_path)
        except OSError:
            size_bytes = None
        if not sha256:
            try:
                sha256 = sha256_file(exe_path)
            except OSError:
                skipped.append("sha256: file unreadable")
    if sha256:
        sha256 = sha256.lower()

    language = ""
    try:
        language = _s(program.getLanguage().getLanguageID().getIdAsString())
    except Exception as exc:  # noqa: BLE001
        skipped.append("language: %s" % exc)
    try:
        executable_format = _s(program.getExecutableFormat())
    except Exception:  # noqa: BLE001
        executable_format = ""
    try:
        image_base = _s(program.getImageBase())
    except Exception:  # noqa: BLE001
        image_base = ""

    elf = parse_elf_hardening(exe_path)

    # Step 2 — 문자열(파일 바이트만 읽음)과 보정 룰 모듈, 게이트 정책
    strings = []
    if exe_path and os.path.isfile(exe_path):
        try:
            strings = risk_rules.extract_printable_strings(exe_path)
        except OSError as exc:
            skipped.append("strings: %s" % exc)
    policy = None
    try:
        policy = risk_rules.load_policy()
    except (OSError, ValueError) as exc:
        skipped.append("policy: %s" % exc)

    collector = NameCollector()
    stats, imports, collect_skipped = _collect_program(program, collector)
    skipped.extend(collect_skipped)
    danger_items = collector.danger_list()

    collected_names = stats["collected_names"]
    toolchain = risk_rules.detect_toolchain(strings, collected_names, kind=elf.get("kind"))
    candidates = risk_rules.scan_risk_candidates(collected_names, strings)

    hardening = {
        "pie": elf.get("pie"),
        "nx": elf.get("nx"),
        "relro": elf.get("relro"),
        "canary": collector.canary,
        "fortify": len(collector.fortify_symbols) > 0,
        "fortify_symbols": list(collector.fortify_symbols),
        "rwx_segments": elf.get("rwx_segments"),
        "rwx_blocks": stats["rwx_blocks"],
        "exec_blocks": stats["exec_blocks"],
        "elf_type": elf.get("elf_type"),
        "interp": elf.get("interp"),
        "gnu_stack_present": elf.get("gnu_stack_present"),
        "gnu_relro_present": elf.get("gnu_relro_present"),
        "bind_now": elf.get("bind_now"),
        "elf_parse": {"available": bool(elf.get("available")), "reason": elf.get("reason")},
    }

    stripped_guess = _guess_stripped(stats)
    # Normalized format comes from our own ELF header parse; the Ghidra loader
    # name ("ELF") is kept separately in loader_format.
    std_format = "elf64" if elf.get("available") else None
    artifact = {
        "name": name,
        "path": exe_path,
        "sha256": sha256,
        "size_bytes": size_bytes,
        "format": std_format or executable_format or None,
        "loader_format": executable_format or None,
        "language": language or None,
        "arch": elf.get("machine") if elf.get("available") else None,
        "kind": elf.get("kind") if elf.get("available") else None,
        "image_base": image_base or None,
        "stripped": stripped_guess,
    }

    findings = build_findings(
        hardening, stats, danger_items, elf, analysis_timed_out, skipped,
        candidates=candidates,
    )

    if policy is not None:
        findings, _meta = risk_rules.calibrate_findings(findings, toolchain["profile"], policy)
        _recal, gate_result = risk_rules.evaluate_summary(
            {"toolchain": toolchain, "findings": findings}, policy
        )
        gate = {
            "policy_id": policy.get("policy_id"),
            "profile": gate_result["profile"],
            "threshold": gate_result["threshold"],
            "verdict": gate_result["verdict"],
            "blocking_total": gate_result["blocking_total"],
            "advisory_total": gate_result["advisory_total"],
            "candidate_total": gate_result["candidate_total"],
            "coverage_total": gate_result["coverage_total"],
            "calibrated_total": gate_result["calibrated_total"],
            "blocking_rules": sorted({f["rule_id"] for f in gate_result["blocking"]}),
        }
    else:
        gate = {
            "policy_id": None,
            "profile": toolchain["profile"],
            "threshold": None,
            "verdict": "incomplete",
            "blocking_total": 0,
            "advisory_total": 0,
            "candidate_total": len(candidates),
            "coverage_total": 1,
            "calibrated_total": 0,
            "blocking_rules": [],
        }

    engine = {
        "ghidra": _ghidra_version(),
        "pyghidra": _package_version("pyghidra"),
        "script": "scripts/ghidra/extract_binary_summary.py",
        "script_version": SCRIPT_VERSION,
        "script_sha256": _script_sha256(),
        "analysis_timed_out": analysis_timed_out,
        "elapsed_ms": int((time.time() - started) * 1000),
    }

    severity_counts = {}
    for item in findings:
        severity_counts[item["severity"]] = severity_counts.get(item["severity"], 0) + 1

    return {
        "schema": SCHEMA,
        "spike": SPIKE_NAME,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "artifact": artifact,
        "engine": engine,
        "toolchain": toolchain,
        "hardening": hardening,
        "symbols": {
            "total": stats["symbols_total"],
            "functions": stats["functions_total"],
            "named_functions": stats["named_functions"],
            "external_functions": stats["external_functions"],
            "external_symbols": stats["external_symbols"],
            "function_samples": stats["function_samples"],
            "names_observed": collector.names_seen,
        },
        "imports": imports,
        "memory_blocks": stats["blocks"],
        "dangerous_api": danger_items,
        "risk_candidates": candidates,
        "findings": findings,
        "gate": gate,
        "summary": {
            "findings_total": len(findings),
            "by_severity": severity_counts,
            "dangerous_api_total": len(danger_items),
            "risk_candidate_total": len(candidates),
            "blocking_total": gate["blocking_total"],
            "calibrated_total": gate["calibrated_total"],
        },
        "coverage": {
            "functions": stats["functions_total"],
            "symbols": stats["symbols_total"],
            "strings_scanned": len(strings),
            "skipped": list(skipped),
        },
    }


# ──────────────────────────────────────────────────────────────────────────────
# Markdown rendering
# ──────────────────────────────────────────────────────────────────────────────
def _code_join(items, limit=40):
    shown = list(items[:limit])
    text = ", ".join("`%s`" % item for item in shown) if shown else "—"
    if len(items) > limit:
        text += " … (+%d)" % (len(items) - limit)
    return text


def render_markdown(summary):
    artifact = summary["artifact"]
    hardening = summary["hardening"]
    symbols = summary["symbols"]
    imports = summary["imports"]
    engine = summary["engine"]
    lines = []
    lines.append("# Ghidra binary summary — `%s`" % artifact["name"])
    lines.append("")
    lines.append("- schema: `%s` · generated: %s" % (summary["schema"], summary["generated_at"]))
    lines.append(
        "- artifact: `%s` · sha256 `%s` · %s B · format %s · language `%s` · kind `%s` · stripped %s"
        % (
            artifact["path"], artifact["sha256"], artifact["size_bytes"],
            artifact["format"], artifact["language"], artifact["kind"], artifact["stripped"],
        )
    )
    lines.append(
        "- engine: Ghidra %s · PyGhidra %s · timed_out=%s · elapsed_ms=%s"
        % (
            engine["ghidra"], engine["pyghidra"], engine["analysis_timed_out"],
            engine["elapsed_ms"],
        )
    )
    toolchain = summary.get("toolchain") or {}
    if toolchain:
        lines.append(
            "- toolchain: profile `%s` · rust=%s · evidence %s"
            % (toolchain.get("profile"), toolchain.get("rust"),
               ", ".join(toolchain.get("evidence") or []) or "—")
        )
    gate = summary.get("gate") or {}
    if gate:
        lines.append(
            "- gate: policy `%s` · threshold `%s` · verdict **%s** · blocking %s · candidates %s · calibrated %s"
            % (gate.get("policy_id"), gate.get("threshold"), gate.get("verdict"),
               gate.get("blocking_total"), gate.get("candidate_total"),
               gate.get("calibrated_total"))
        )
    lines.append("")
    lines.append("## Hardening")
    lines.append("| pie | nx | relro | canary | fortify | rwx_seg | rwx_blk | interp | elf_type |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    lines.append(
        "| %s | %s | %s | %s | %s | %s | %s | %s | %s |"
        % (
            hardening["pie"], hardening["nx"], hardening["relro"], hardening["canary"],
            hardening["fortify"], hardening["rwx_segments"], hardening["rwx_blocks"],
            hardening["interp"], hardening["elf_type"],
        )
    )
    lines.append("")
    lines.append("## Symbols & imports")
    lines.append(
        "- symbols: %s · functions: %s · named functions: %s · external functions: %s · external symbols: %s"
        % (
            symbols["total"], symbols["functions"], symbols["named_functions"],
            symbols["external_functions"], symbols["external_symbols"],
        )
    )
    lines.append("- function samples: %s" % _code_join(symbols["function_samples"], 30))
    lines.append("- import functions: %s" % _code_join(imports["functions"], 40))
    lines.append("- import symbols: %s" % _code_join(imports["symbols"], 40))
    lines.append("")
    lines.append("## Dangerous API hits (%d)" % len(summary["dangerous_api"]))
    if summary["dangerous_api"]:
        lines.append("| rule | api | severity | sources | hits | addresses |")
        lines.append("|---|---|---|---|---:|---|")
        for item in summary["dangerous_api"]:
            lines.append(
                "| %s | `%s` | %s | %s | %s | %s |"
                % (
                    item["rule_id"], item["api"], item["severity"],
                    ", ".join(item["sources"]), item["hit_count"],
                    ", ".join(item["addresses"]) or "—",
                )
            )
    else:
        lines.append("없음")
    lines.append("")
    lines.append("## Risk candidates (%d)" % len(summary.get("risk_candidates") or []))
    if summary.get("risk_candidates"):
        lines.append("| rule | category | severity | confidence | basis | hits | matches |")
        lines.append("|---|---|---|---|---:|---:|---|")
        for item in summary["risk_candidates"]:
            lines.append(
                "| %s | %s | %s | %s | %s | %s | %s |"
                % (
                    item["rule_id"], item.get("category"), item["severity"],
                    item.get("confidence"), "+".join(item.get("basis") or []),
                    item.get("hit_count"), _code_join(item.get("matches") or [], 8),
                )
            )
    else:
        lines.append("없음")
    lines.append("")
    lines.append("## Findings (%d)" % len(summary["findings"]))
    if summary["findings"]:
        lines.append("| rule | severity | blocking | candidate | cwe | confidence | message |")
        lines.append("|---|---|---|---|---|---|---|")
        for item in summary["findings"]:
            lines.append(
                "| %s | %s | %s | %s | %s | %s | %s |"
                % (
                    item["rule_id"], item["severity"], item.get("blocking", False),
                    item.get("candidate", False), item["cwe"] or "—",
                    item["confidence"], item["message"],
                )
            )
    else:
        lines.append("없음")
    lines.append("")
    lines.append("## Coverage")
    lines.append(
        "- functions: %s · symbols: %s · strings scanned: %s · skipped: %s"
        % (summary["coverage"]["functions"], summary["coverage"]["symbols"],
           summary["coverage"].get("strings_scanned"),
           "; ".join(summary["coverage"]["skipped"]) or "none")
    )
    lines.append("")
    return "\n".join(lines)


# ──────────────────────────────────────────────────────────────────────────────
# Entry point (Ghidra postScript)
# ──────────────────────────────────────────────────────────────────────────────
def _write_text(path, text):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def main(script_args=None):
    if script_args is None:
        get_args = _injected("getScriptArgs")
        if get_args is None:
            raise RuntimeError("extract_binary_summary.py must run inside Ghidra (PyGhidra postScript)")
        script_args = [str(arg) for arg in (get_args() or [])]
    if not script_args:
        raise SystemExit("usage: extract_binary_summary.py <out.json> [out.md]")

    program = _injected("currentProgram")
    if program is None:
        raise RuntimeError("currentProgram is not available (run as -postScript after -import)")

    analysis_timed_out = None
    timeout_query = _injected("analysisTimeoutOccurred")
    if timeout_query is not None:
        try:
            analysis_timed_out = bool(timeout_query())
        except Exception:  # noqa: BLE001 - optional HeadlessScript method
            analysis_timed_out = None

    summary = build_summary(program, analysis_timed_out=analysis_timed_out)

    out_json = script_args[0]
    _write_text(out_json, json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    if len(script_args) > 1:
        _write_text(script_args[1], render_markdown(summary))
    print("NextSAST binary summary written: %s (findings=%d, dangerous_api=%d)" % (
        out_json, len(summary["findings"]), len(summary["dangerous_api"]),
    ))


if __name__ == "__main__":
    main()
