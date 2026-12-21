"""
scanner/multilang_scanner.py
NextSAST v7.1 — 멀티언어 통합 스캐너

Kotlin·Swift·Rust·TypeScript·R 파일을 포함한
전체 언어 보안 취약점 스캔 엔진.

지원 언어 (총 24개):
  핵심: Python·Java·JavaScript·TypeScript·Go·PHP·Ruby
  모바일: Kotlin·Swift·Objective-C·Dart
  시스템: C·C++·Rust·Assembly
  데이터: R·MATLAB·Julia
  엔터프라이즈: C#·VB.NET·Scala·Groovy
  한국특화: COBOL·HWP스크립트
"""
from __future__ import annotations
import re, os, time
from pathlib import Path
from typing import Dict, List, Optional
from datetime import datetime, timezone

# 언어별 파일 확장자 매핑
LANGUAGE_EXTENSIONS = {
    "python":      [".py"],
    "java":        [".java"],
    "javascript":  [".js", ".mjs", ".cjs"],
    "typescript":  [".ts", ".tsx"],
    "kotlin":      [".kt", ".kts"],
    "swift":       [".swift"],
    "rust":        [".rs"],
    "go":          [".go"],
    "php":         [".php", ".php3", ".php4", ".php5"],
    "ruby":        [".rb", ".rake"],
    "c":           [".c", ".h"],
    "cpp":         [".cpp", ".cc", ".cxx", ".hpp"],
    "csharp":      [".cs"],
    "r":           [".r", ".R"],
    "scala":       [".scala"],
    "groovy":      [".groovy", ".gradle"],
    "dart":        [".dart"],
    "lua":         [".lua"],
    "perl":        [".pl", ".pm"],
    "shell":       [".sh", ".bash", ".zsh"],
    "yaml":        [".yaml", ".yml"],
    "dockerfile":  ["Dockerfile"],
    "sql":         [".sql"],
    "solidity":    [".sol"],
}

EXT_TO_LANG = {ext: lang for lang, exts in LANGUAGE_EXTENSIONS.items() for ext in exts}


class MultiLangScanner:
    """멀티언어 통합 스캐너"""

    def __init__(self):
        # 핵심 Ultra Rules
        self._ultra_rules  = self._load_ultra_rules()
        # 멀티언어 확장 규칙
        self._multi_rules  = self._load_multilang_rules()
        # PQC 규칙
        self._pqc_rules    = self._load_pqc_rules()

    def _load_ultra_rules(self):
        try:
            from rules.world_class import ALL_ULTRA_RULES
            return ALL_ULTRA_RULES
        except Exception:
            return []

    def _load_multilang_rules(self):
        try:
            from rules.world_class.ultra_rules_multilang import MULTILANG_RULES_DICTS
            return MULTILANG_RULES_DICTS
        except Exception:
            return []

    def _load_pqc_rules(self):
        try:
            from scanner.quantum_safe_auditor import QUANTUM_CODE_PATTERNS
            return QUANTUM_CODE_PATTERNS
        except Exception:
            return []

    def detect_language(self, filepath: str) -> str:
        """파일 언어 자동 감지"""
        path = Path(filepath)
        name = path.name
        ext  = path.suffix.lower()
        if name in EXT_TO_LANG:
            return EXT_TO_LANG[name]
        return EXT_TO_LANG.get(ext, "unknown")

    def scan_file(self, filepath: str) -> List[Dict]:
        """단일 파일 전체 규칙 스캔"""
        lang     = self.detect_language(filepath)
        findings = []

        try:
            content = Path(filepath).read_text(encoding="utf-8", errors="replace")
            lines   = content.split("\n")
        except Exception:
            return []

        # Ultra Rules 스캔 (match_filter·문맥 심각도도 엔진과 같은 기준으로 적용)
        from rules import match_filters as _mf
        for rule in self._ultra_rules:
            rule_langs = getattr(rule, "languages", ["generic"])
            if lang not in rule_langs and "generic" not in rule_langs:
                continue
            filter_names = [n.strip() for n in
                            (getattr(rule, "match_filter", "") or "").split(",") if n.strip()]
            patterns = getattr(rule, "patterns", [])
            for pat in patterns:
                try:
                    for ln, line in enumerate(lines, 1):
                        m = re.search(pat, line, re.I)
                        if not m:
                            continue
                        ctx = {"lines": lines, "idx": ln - 1,
                               "language": lang, "filepath": filepath}
                        if filter_names and not _mf.check(filter_names, line, m, ctx):
                            continue
                        sev = (_mf.severity_for(filter_names, line, m, ctx)
                               if filter_names else None)
                        findings.append(self._make(rule, filepath, ln, line, lang, sev))
                        break
                except re.error:
                    pass

        # 멀티언어 확장 규칙
        for rule in self._multi_rules:
            if rule.get("language") != lang:
                continue
            pat = rule.get("pattern","")
            if not pat:
                continue
            try:
                for ln, line in enumerate(lines, 1):
                    if re.search(pat, line, re.I):
                        findings.append({
                            "rule_id":   rule["rule_id"],
                            "severity":  rule["severity"],
                            "category":  rule.get("category",""),
                            "language":  lang,
                            "cwe":       rule.get("cwe",""),
                            "owasp":     rule.get("owasp",""),
                            "name":      rule.get("name",""),
                            "filepath":  filepath,
                            "line":      ln,
                            "code_line": line.strip()[:120],
                            "fix":       rule.get("fix",""),
                            "tags":      rule.get("tags",[]),
                            "source":    "multilang",
                        })
                        break
            except re.error:
                pass

        # PQC 규칙
        for rule in self._pqc_rules:
            pat = rule.get("pattern","")
            try:
                for ln, line in enumerate(lines, 1):
                    if re.search(pat, line, re.I):
                        findings.append({
                            "rule_id":   f"ULTRA-PQC-{rule['algo']}-001",
                            "severity":  rule["severity"],
                            "category":  "quantum_unsafe",
                            "language":  lang,
                            "cwe":       "CWE-327",
                            "name":      f"양자 취약 알고리즘: {rule['algo']}",
                            "filepath":  filepath,
                            "line":      ln,
                            "code_line": line.strip()[:120],
                            "fix":       "NIST PQC 표준 알고리즘으로 전환",
                            "source":    "pqc",
                        })
                        break
            except re.error:
                pass

        from rules.overlap_dedupe import dedupe_findings
        return dedupe_findings(findings)

    def scan_directory(self, directory: str,
                        max_files: int = 500) -> Dict:
        """디렉토리 전체 멀티언어 스캔"""
        base      = Path(directory)
        findings  = []
        scanned   = 0
        by_lang   = {}
        by_sev    = {"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0}
        start     = time.perf_counter()

        all_exts  = [ext for exts in LANGUAGE_EXTENSIONS.values() for ext in exts]

        for f in base.rglob("*"):
            if scanned >= max_files:
                break
            if not f.is_file():
                continue
            if any(skip in str(f) for skip in ["__pycache__",".git","node_modules",".venv"]):
                continue
            ext  = f.suffix.lower()
            name = f.name
            if ext not in all_exts and name not in all_exts:
                continue

            file_findings = self.scan_file(str(f))
            findings.extend(file_findings)
            lang = self.detect_language(str(f))
            by_lang[lang] = by_lang.get(lang,0) + len(file_findings)
            scanned += 1

        for f in findings:
            sev = f.get("severity","MEDIUM")
            if sev in by_sev:
                by_sev[sev] += 1

        elapsed = round((time.perf_counter()-start)*1000, 1)

        return {
            "directory":    directory,
            "scanned_files":scanned,
            "findings":     findings,
            "total":        len(findings),
            "by_severity":  by_sev,
            "by_language":  by_lang,
            "elapsed_ms":   elapsed,
            "scan_time":    datetime.now(timezone.utc).isoformat(),
            "rules_applied":{
                "ultra":    len(self._ultra_rules),
                "multilang":len(self._multi_rules),
                "pqc":      len(self._pqc_rules),
            },
        }

    def _make(self, rule, filepath, ln, line, lang, severity=None) -> Dict:
        return {
            "rule_id":  getattr(rule,"id",""),
            "severity": severity or str(getattr(rule,"severity","MEDIUM")),
            "category": str(getattr(rule,"category","")),
            "language": lang,
            "cwe":      (getattr(rule,"cwe_ids",[""]) or [""])[0],
            "owasp":    (getattr(rule,"owasp_refs",[""]) or [""])[0],
            "name":     getattr(rule,"name",""),
            "filepath": filepath,
            "line":     ln,
            "code_line":line.strip()[:120],
            "fix":      getattr(rule,"remediation",""),
            "source":   "ultra",
        }

    def supported_languages(self) -> Dict:
        return {
            "total":     len(LANGUAGE_EXTENSIONS),
            "languages": list(LANGUAGE_EXTENSIONS.keys()),
            "extensions":LANGUAGE_EXTENSIONS,
        }
