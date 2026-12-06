"""
scanner/custom_rule_manager.py
NextSAST v7.1 — 커스텀 보안 룰 등록·관리

조직 특화 보안 규칙을 CLI/YAML/JSON으로 등록하고
Ultra Rules 엔진에 즉시 통합합니다.

기능:
  - YAML/JSON 형식 커스텀 룰 파일 로드
  - CLI로 패턴·메시지·심각도 즉시 등록
  - 규칙 활성화·비활성화·삭제
  - 룰 테스트 (샘플 코드로 검증)
  - Ultra Rules 엔진에 동적 통합
  - 조직별 룰셋 관리
"""
from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


CUSTOM_RULE_SCHEMA = {
    "id":          str,   # 필수: CUSTOM-XXX-001
    "name":        str,   # 필수: 규칙 이름
    "severity":    str,   # 필수: CRITICAL/HIGH/MEDIUM/LOW
    "patterns":    list,  # 필수: 정규식 패턴 목록
    "languages":   list,  # 선택: 대상 언어
    "description": str,   # 선택: 설명
    "remediation": str,   # 선택: 조치 방법
    "category":    str,   # 선택: 카테고리
    "isms_control":str,   # 선택: ISMS-P 통제항목
    "law_refs":    list,  # 선택: 관련 법령
    "cvss_base":   float, # 선택: CVSS 점수
    "tags":        list,  # 선택: 태그
    "enabled":     bool,  # 선택: 활성화 여부 (기본 True)
    "org":         str,   # 선택: 조직명
}

SEVERITIES = {"CRITICAL","HIGH","MEDIUM","LOW","INFO"}


class CustomRuleManager:
    """
    커스텀 보안 룰 관리자

    조직 특화 규칙을 Ultra Rules 엔진에 동적으로 통합
    """

    def __init__(self, db_path: str = "./scanner/custom_rules.db",
                 rules_dir: str = "./scanner/custom_rules/"):
        self.db_path   = db_path
        self.rules_dir = Path(rules_dir)
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS custom_rules (
                rule_id     TEXT PRIMARY KEY,
                name        TEXT NOT NULL,
                severity    TEXT NOT NULL,
                patterns    TEXT NOT NULL,  -- JSON list
                languages   TEXT DEFAULT '[]',
                description TEXT DEFAULT '',
                remediation TEXT DEFAULT '',
                category    TEXT DEFAULT 'custom',
                isms_control TEXT DEFAULT '',
                law_refs    TEXT DEFAULT '[]',
                cvss_base   REAL DEFAULT 5.0,
                tags        TEXT DEFAULT '[]',
                enabled     INTEGER DEFAULT 1,
                org         TEXT DEFAULT 'default',
                created_at  TEXT,
                updated_at  TEXT,
                hit_count   INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS rule_test_results (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id     TEXT,
                test_code   TEXT,
                language    TEXT,
                matched     INTEGER DEFAULT 0,
                matched_patterns TEXT,
                tested_at   TEXT
            );
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ── 룰 등록 ───────────────────────────────────────────────────────────────
    def add_rule(self, rule: Dict) -> Dict:
        """
        커스텀 룰 등록

        Args:
            rule: 룰 정의 딕셔너리

        Returns:
            등록 결과
        """
        # 검증
        errors = self._validate(rule)
        if errors:
            return {"ok": False, "errors": errors}

        rule_id  = rule["id"]
        patterns = rule["patterns"]
        severity = rule["severity"].upper()

        # 패턴 유효성 검사
        invalid_patterns = []
        for pat in patterns:
            try:
                re.compile(pat)
            except re.error as e:
                invalid_patterns.append({"pattern": pat, "error": str(e)})
        if invalid_patterns:
            return {"ok": False, "errors": [f"잘못된 정규식: {p}" for p in invalid_patterns]}

        now = datetime.now(timezone.utc).isoformat()
        conn = self._conn()
        conn.execute("""
            INSERT OR REPLACE INTO custom_rules
            (rule_id, name, severity, patterns, languages, description,
             remediation, category, isms_control, law_refs, cvss_base,
             tags, enabled, org, created_at, updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            rule_id,
            rule.get("name",""),
            severity,
            json.dumps(patterns),
            json.dumps(rule.get("languages",["python","javascript","java"])),
            rule.get("description",""),
            rule.get("remediation",""),
            rule.get("category","custom"),
            rule.get("isms_control",""),
            json.dumps(rule.get("law_refs",[])),
            float(rule.get("cvss_base",5.0)),
            json.dumps(rule.get("tags",[])),
            int(rule.get("enabled",True)),
            rule.get("org","default"),
            now, now,
        ))
        conn.commit()
        conn.close()

        logger.info("[CustomRule] 등록: %s [%s]", rule_id, severity)
        return {
            "ok":      True,
            "rule_id": rule_id,
            "name":    rule.get("name",""),
            "severity": severity,
            "patterns": len(patterns),
        }

    def add_rules_from_file(self, filepath: str) -> Dict:
        """YAML/JSON 파일에서 룰 일괄 등록"""
        try:
            content = Path(filepath).read_text(encoding="utf-8")
            if filepath.endswith((".yml",".yaml")):
                try:
                    import yaml
                    data = yaml.safe_load(content)
                except ImportError:
                    return {"ok": False, "error": "PyYAML 미설치: pip install pyyaml"}
            else:
                data = json.loads(content)

            rules = data if isinstance(data, list) else data.get("rules",[])
            results = []
            for rule in rules:
                r = self.add_rule(rule)
                results.append(r)

            ok_count  = sum(1 for r in results if r.get("ok"))
            err_count = len(results) - ok_count
            return {
                "ok":        err_count == 0,
                "total":     len(results),
                "ok_count":  ok_count,
                "err_count": err_count,
                "results":   results,
            }
        except (OSError, json.JSONDecodeError) as e:
            return {"ok": False, "error": str(e)}

    # ── 룰 테스트 ─────────────────────────────────────────────────────────────
    def test_rule(self, rule_id: str,
                  test_code: str,
                  language: str = "python") -> Dict:
        """룰을 샘플 코드로 테스트"""
        conn = self._conn()
        row = conn.execute(
            "SELECT * FROM custom_rules WHERE rule_id=?", (rule_id,)
        ).fetchone()
        conn.close()

        if not row:
            return {"ok": False, "error": f"룰 없음: {rule_id}"}

        patterns = json.loads(row["patterns"])
        matched  = []
        for pat in patterns:
            try:
                m = re.search(pat, test_code, re.IGNORECASE | re.MULTILINE)
                if m:
                    matched.append({
                        "pattern": pat,
                        "match":   m.group()[:100],
                        "pos":     m.start(),
                    })
            except re.error:
                pass

        # 결과 저장
        conn = self._conn()
        conn.execute("""
            INSERT INTO rule_test_results
            (rule_id, test_code, language, matched, matched_patterns, tested_at)
            VALUES (?,?,?,?,?,?)
        """, (rule_id, test_code[:500], language,
              len(matched) > 0,
              json.dumps(matched),
              datetime.now(timezone.utc).isoformat()))
        conn.commit()
        conn.close()

        return {
            "ok":       True,
            "rule_id":  rule_id,
            "matched":  len(matched) > 0,
            "count":    len(matched),
            "details":  matched,
        }

    # ── Ultra Rules 통합 ─────────────────────────────────────────────────────
    def get_as_ultra_rules(self, org: str = None) -> List:
        """커스텀 룰을 UltraRule 객체 목록으로 반환"""
        try:
            from rules.world_class.ultra_rules_engine import (
                UltraRule, Severity, Category
            )
        except ImportError:
            return []

        conn = self._conn()
        query = "SELECT * FROM custom_rules WHERE enabled=1"
        params = []
        if org:
            query += " AND org=?"
            params.append(org)
        rows = conn.execute(query, params).fetchall()
        conn.close()

        ultra_rules = []
        sev_map = {
            "CRITICAL": Severity.CRITICAL,
            "HIGH":     Severity.HIGH,
            "MEDIUM":   Severity.MEDIUM,
            "LOW":      Severity.LOW,
            "INFO":     Severity.INFO,
        }
        for row in rows:
            try:
                patterns  = json.loads(row["patterns"])
                languages = json.loads(row["languages"])
                law_refs  = json.loads(row["law_refs"])
                tags      = json.loads(row["tags"])

                rule = UltraRule(
                    id          = row["rule_id"],
                    name        = row["name"],
                    severity    = sev_map.get(row["severity"], Severity.MEDIUM),
                    category    = Category.INJECTION,  # 기본값
                    cwe_ids     = [],
                    owasp_refs  = [],
                    isms_p_ctrl = row["isms_control"] or "",
                    law_refs    = law_refs,
                    patterns    = patterns,
                    languages   = languages or ["python","javascript","java"],
                    description = row["description"] or row["name"],
                    remediation = row["remediation"] or "",
                    cvss_base   = float(row["cvss_base"] or 5.0),
                    tags        = tags,
                )
                ultra_rules.append(rule)
            except Exception as e:
                logger.debug("[CustomRule] UltraRule 변환 실패 %s: %s",
                             row["rule_id"], e)

        return ultra_rules

    def get_merged_engine(self, org: str = None):
        """Ultra Rules + 커스텀 룰 통합 엔진 반환"""
        from rules.world_class import ALL_ULTRA_RULES, get_ultra_engine
        from rules.world_class.ultra_rules_engine import UltraRulesEngine

        custom_rules = self.get_as_ultra_rules(org)
        merged = ALL_ULTRA_RULES + custom_rules
        return UltraRulesEngine(merged)

    # ── CRUD ──────────────────────────────────────────────────────────────────
    def enable_rule(self, rule_id: str) -> bool:
        return self._set_enabled(rule_id, True)

    def disable_rule(self, rule_id: str) -> bool:
        return self._set_enabled(rule_id, False)

    def _set_enabled(self, rule_id: str, enabled: bool) -> bool:
        conn = self._conn()
        conn.execute(
            "UPDATE custom_rules SET enabled=?, updated_at=? WHERE rule_id=?",
            (int(enabled), datetime.now(timezone.utc).isoformat(), rule_id)
        )
        changed = conn.execute("SELECT changes()").fetchone()[0]
        conn.commit()
        conn.close()
        return changed > 0

    def delete_rule(self, rule_id: str) -> bool:
        conn = self._conn()
        conn.execute("DELETE FROM custom_rules WHERE rule_id=?", (rule_id,))
        changed = conn.execute("SELECT changes()").fetchone()[0]
        conn.commit()
        conn.close()
        return changed > 0

    def list_rules(self, org: str = None,
                   enabled_only: bool = False) -> List[Dict]:
        conn = self._conn()
        query = "SELECT rule_id, name, severity, enabled, org, hit_count, created_at FROM custom_rules"
        conditions = []
        params = []
        if org:
            conditions.append("org=?"); params.append(org)
        if enabled_only:
            conditions.append("enabled=1")
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY severity, rule_id"
        rows = conn.execute(query, params).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def export_rules(self, output_path: str,
                     org: str = None) -> str:
        """룰셋 JSON 내보내기"""
        conn = self._conn()
        query = "SELECT * FROM custom_rules WHERE enabled=1"
        params = []
        if org:
            query += " AND org=?"; params.append(org)
        rows = conn.execute(query, params).fetchall()
        conn.close()

        rules = []
        for row in rows:
            r = dict(row)
            for key in ["patterns","languages","law_refs","tags"]:
                try:
                    r[key] = json.loads(r[key])
                except Exception:
                    pass
            rules.append(r)

        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path,"w",encoding="utf-8") as f:
            json.dump({"rules":rules,"exported_at":datetime.now(timezone.utc).isoformat()},
                      f, ensure_ascii=False, indent=2)
        return output_path

    def _validate(self, rule: Dict) -> List[str]:
        errors = []
        if not rule.get("id"):
            errors.append("id 필수")
        elif not re.match(r'^[A-Z][\w-]+$', rule["id"]):
            errors.append(f"id 형식 오류: {rule['id']} (영문 대문자 시작, 영숫자·-·_ 허용)")
        if not rule.get("name"):
            errors.append("name 필수")
        if not rule.get("severity") or rule["severity"].upper() not in SEVERITIES:
            errors.append(f"severity 필수 (CRITICAL/HIGH/MEDIUM/LOW/INFO): {rule.get('severity','')}")
        if not rule.get("patterns") or not isinstance(rule["patterns"], list):
            errors.append("patterns 필수 (목록 형식)")
        elif len(rule["patterns"]) == 0:
            errors.append("patterns 최소 1개 필요")
        return errors

    def stats(self) -> Dict:
        conn = self._conn()
        total   = conn.execute("SELECT COUNT(*) FROM custom_rules").fetchone()[0]
        enabled = conn.execute("SELECT COUNT(*) FROM custom_rules WHERE enabled=1").fetchone()[0]
        by_sev  = {r[0]:r[1] for r in conn.execute(
            "SELECT severity, COUNT(*) FROM custom_rules GROUP BY severity")}
        orgs    = [r[0] for r in conn.execute(
            "SELECT DISTINCT org FROM custom_rules").fetchall()]
        conn.close()
        return {
            "total":      total,
            "enabled":    enabled,
            "disabled":   total - enabled,
            "by_severity": by_sev,
            "organizations": orgs,
        }
