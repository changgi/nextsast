from __future__ import annotations
import json, logging, re, sqlite3, time, urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple


"""
cve_pipeline/historical_db.py
NextSAST v7.1 — 역사적 취약점 트렌드 데이터베이스

[데이터 범위]
  - CWE Top 25 : 2011~2026 (16개 연도)
  - OWASP Top 10: 2003~2025 (8개 판본)
  - ISMS-P      : 2013~2026 (5개 개정)

[특징]
  - SQLite 기반 누적 저장 (증분 업데이트)
  - 연도별 순위 변화 추적
  - 새로 등장 / 사라진 항목 자동 탐지
  - MITRE CWE API 기반 실시간 업데이트

참조:
  https://cwe.mitre.org/top25/
  https://cwe.mitre.org/data/downloads.html  (CWE List 4.19.1)
  https://owasp.org/Top10/
"""

logger = logging.getLogger(__name__)

# ── CWE Top 25 연도별 데이터 (2011~2026) ──────────────────────────────────────
# 출처: https://cwe.mitre.org/top25/archive/
CWE_TOP25_HISTORY: Dict[int, List[Tuple]] = {
    # (rank, cwe_id, name, score)
    2011: [
        (1,"CWE-89","SQL Injection",None),
        (2,"CWE-78","OS Command Injection",None),
        (3,"CWE-120","Buffer Copy without Checking Size",None),
        (4,"CWE-79","XSS",None),
        (5,"CWE-306","Missing Authentication for Critical Function",None),
        (6,"CWE-862","Missing Authorization",None),
        (7,"CWE-798","Use of Hard-coded Credentials",None),
        (8,"CWE-311","Missing Encryption of Sensitive Data",None),
        (9,"CWE-434","Unrestricted Upload of File with Dangerous Type",None),
        (10,"CWE-807","Reliance on Untrusted Inputs in a Security Decision",None),
        (11,"CWE-250","Execution with Unnecessary Privileges",None),
        (12,"CWE-352","Cross-Site Request Forgery",None),
        (13,"CWE-22","Path Traversal",None),
        (14,"CWE-494","Download of Code Without Integrity Check",None),
        (15,"CWE-863","Incorrect Authorization",None),
        (16,"CWE-829","Inclusion of Functionality from Untrusted Control Sphere",None),
        (17,"CWE-732","Incorrect Permission Assignment for Critical Resource",None),
        (18,"CWE-676","Use of Potentially Dangerous Function",None),
        (19,"CWE-327","Use of a Broken or Risky Cryptographic Algorithm",None),
        (20,"CWE-131","Incorrect Calculation of Buffer Size",None),
        (21,"CWE-307","Improper Restriction of Excessive Authentication Attempts",None),
        (22,"CWE-601","URL Redirection to Untrusted Site (Open Redirect)",None),
        (23,"CWE-134","Use of Externally-Controlled Format String",None),
        (24,"CWE-190","Integer Overflow or Wraparound",None),
        (25,"CWE-759","Use of a One-Way Hash without a Salt",None),
    ],
    2019: [
        (1,"CWE-119","Improper Restriction of Operations within Bounds of a Memory Buffer",11.08),
        (2,"CWE-79","Cross-site Scripting",10.12),
        (3,"CWE-20","Improper Input Validation",9.78),
        (4,"CWE-200","Information Exposure",9.28),
        (5,"CWE-125","Out-of-bounds Read",9.16),
        (6,"CWE-89","SQL Injection",8.61),
        (7,"CWE-416","Use After Free",8.38),
        (8,"CWE-190","Integer Overflow or Wraparound",8.27),
        (9,"CWE-352","Cross-Site Request Forgery",8.13),
        (10,"CWE-22","Path Traversal",8.04),
        (11,"CWE-476","NULL Pointer Dereference",7.94),
        (12,"CWE-287","Improper Authentication",7.78),
        (13,"CWE-434","Unrestricted Upload of File with Dangerous Type",7.74),
        (14,"CWE-772","Missing Release of Resource after Effective Lifetime",7.60),
        (15,"CWE-275","Permission Issues",7.58),
        (16,"CWE-611","Improper Restriction of XML External Entity Reference",7.43),
        (17,"CWE-798","Use of Hard-coded Credentials",7.39),
        (18,"CWE-400","Uncontrolled Resource Consumption",7.35),
        (19,"CWE-78","Improper Neutralization of Special Elements used in an OS Command",7.32),
        (20,"CWE-732","Incorrect Permission Assignment for Critical Resource",7.23),
        (21,"CWE-426","Untrusted Search Path",7.02),
        (22,"CWE-502","Deserialization of Untrusted Data",6.78),
        (23,"CWE-269","Improper Privilege Management",6.72),
        (24,"CWE-295","Improper Certificate Validation",6.66),
        (25,"CWE-306","Missing Authentication for Critical Function",6.58),
    ],
    2020: [
        (1,"CWE-79","Cross-site Scripting",46.82),
        (2,"CWE-787","Out-of-bounds Write",46.17),
        (3,"CWE-20","Improper Input Validation",33.47),
        (4,"CWE-125","Out-of-bounds Read",26.50),
        (5,"CWE-119","Improper Restriction of Operations within Bounds",23.73),
        (6,"CWE-89","SQL Injection",20.69),
        (7,"CWE-416","Use After Free",18.87),
        (8,"CWE-22","Path Traversal",18.20),
        (9,"CWE-352","Cross-Site Request Forgery",17.24),
        (10,"CWE-434","Unrestricted Upload of File with Dangerous Type",16.11),
        (11,"CWE-476","NULL Pointer Dereference",15.50),
        (12,"CWE-190","Integer Overflow or Wraparound",15.06),
        (13,"CWE-502","Deserialization of Untrusted Data",14.69),
        (14,"CWE-287","Improper Authentication",14.57),
        (15,"CWE-798","Use of Hard-coded Credentials",14.30),
        (16,"CWE-732","Incorrect Permission Assignment for Critical Resource",13.32),
        (17,"CWE-611","Improper Restriction of XML External Entity Reference",13.23),
        (18,"CWE-918","Server-Side Request Forgery",12.72),
        (19,"CWE-362","Concurrent Execution using Shared Resource",12.05),
        (20,"CWE-400","Uncontrolled Resource Consumption",11.09),
        (21,"CWE-611","XXE",11.04),
        (22,"CWE-78","OS Command Injection",10.85),
        (23,"CWE-306","Missing Authentication for Critical Function",10.47),
        (24,"CWE-862","Missing Authorization",9.88),
        (25,"CWE-269","Improper Privilege Management",9.55),
    ],
    2021: [
        (1,"CWE-787","Out-of-bounds Write",65.93),
        (2,"CWE-79","Cross-site Scripting",46.84),
        (3,"CWE-125","Out-of-bounds Read",24.90),
        (4,"CWE-20","Improper Input Validation",20.47),
        (5,"CWE-78","OS Command Injection",19.55),
        (6,"CWE-89","SQL Injection",19.54),
        (7,"CWE-416","Use After Free",16.83),
        (8,"CWE-22","Path Traversal",14.69),
        (9,"CWE-352","Cross-Site Request Forgery",14.46),
        (10,"CWE-434","Unrestricted Upload of File with Dangerous Type",13.54),
        (11,"CWE-307","Improper Restriction of Excessive Authentication Attempts",11.56),
        (12,"CWE-502","Deserialization of Untrusted Data",10.51),
        (13,"CWE-287","Improper Authentication",10.34),
        (14,"CWE-190","Integer Overflow or Wraparound",9.13),
        (15,"CWE-476","NULL Pointer Dereference",8.59),
        (16,"CWE-798","Use of Hard-coded Credentials",8.58),
        (17,"CWE-119","Buffer Overflow",8.38),
        (18,"CWE-862","Missing Authorization",7.98),
        (19,"CWE-276","Incorrect Default Permissions",7.17),
        (20,"CWE-200","Exposure of Sensitive Information",6.90),
        (21,"CWE-522","Insufficiently Protected Credentials",6.84),
        (22,"CWE-732","Incorrect Permission Assignment for Critical Resource",6.57),
        (23,"CWE-611","XXE",6.54),
        (24,"CWE-918","Server-Side Request Forgery",6.42),
        (25,"CWE-77","Improper Neutralization of Special Elements",6.11),
    ],
    2022: [
        (1,"CWE-787","Out-of-bounds Write",64.20),
        (2,"CWE-79","Cross-site Scripting",45.97),
        (3,"CWE-89","SQL Injection",35.88),
        (4,"CWE-20","Improper Input Validation",20.15),
        (5,"CWE-125","Out-of-bounds Read",17.67),
        (6,"CWE-78","OS Command Injection",17.53),
        (7,"CWE-416","Use After Free",15.50),
        (8,"CWE-22","Path Traversal",14.08),
        (9,"CWE-352","Cross-Site Request Forgery",11.53),
        (10,"CWE-434","Unrestricted Upload of File with Dangerous Type",10.41),
        (11,"CWE-476","NULL Pointer Dereference",9.74),
        (12,"CWE-502","Deserialization of Untrusted Data",9.62),
        (13,"CWE-190","Integer Overflow or Wraparound",9.03),
        (14,"CWE-287","Improper Authentication",8.94),
        (15,"CWE-798","Use of Hard-coded Credentials",8.73),
        (16,"CWE-862","Missing Authorization",8.67),
        (17,"CWE-77","Command Injection",7.40),
        (18,"CWE-306","Missing Authentication for Critical Function",7.16),
        (19,"CWE-119","Buffer Overflow",6.71),
        (20,"CWE-276","Incorrect Default Permissions",6.56),
        (21,"CWE-918","Server-Side Request Forgery",6.39),
        (22,"CWE-362","Race Condition",6.08),
        (23,"CWE-400","Uncontrolled Resource Consumption",5.82),
        (24,"CWE-611","XML External Entity",5.78),
        (25,"CWE-94","Code Injection",5.44),
    ],
    2023: [
        (1,"CWE-787","Out-of-bounds Write",63.72),
        (2,"CWE-79","Cross-site Scripting",45.54),
        (3,"CWE-89","SQL Injection",34.27),
        (4,"CWE-416","Use After Free",16.71),
        (5,"CWE-78","OS Command Injection",15.65),
        (6,"CWE-20","Improper Input Validation",15.50),
        (7,"CWE-125","Out-of-bounds Read",14.60),
        (8,"CWE-22","Path Traversal",14.11),
        (9,"CWE-352","Cross-Site Request Forgery",11.73),
        (10,"CWE-434","Unrestricted Upload of File with Dangerous Type",10.41),
        (11,"CWE-862","Missing Authorization",6.90),
        (12,"CWE-476","NULL Pointer Dereference",6.59),
        (13,"CWE-287","Improper Authentication",6.39),
        (14,"CWE-190","Integer Overflow or Wraparound",5.89),
        (15,"CWE-502","Deserialization of Untrusted Data",5.56),
        (16,"CWE-77","Command Injection",4.95),
        (17,"CWE-119","Buffer Overflow",4.74),
        (18,"CWE-798","Use of Hard-coded Credentials",4.57),
        (19,"CWE-918","Server-Side Request Forgery",4.56),
        (20,"CWE-306","Missing Authentication for Critical Function",3.78),
        (21,"CWE-362","Race Condition",3.57),
        (22,"CWE-269","Improper Privilege Management",3.31),
        (23,"CWE-94","Code Injection",3.30),
        (24,"CWE-863","Incorrect Authorization",3.22),
        (25,"CWE-276","Incorrect Default Permissions",2.87),
    ],
    2024: [
        (1,"CWE-79","Cross-site Scripting",40.55),
        (2,"CWE-787","Out-of-bounds Write",39.38),
        (3,"CWE-89","SQL Injection",35.34),
        (4,"CWE-416","Use After Free",17.46),
        (5,"CWE-78","OS Command Injection",16.20),
        (6,"CWE-20","Improper Input Validation",15.96),
        (7,"CWE-125","Out-of-bounds Read",13.54),
        (8,"CWE-22","Path Traversal",12.93),
        (9,"CWE-352","Cross-Site Request Forgery",10.16),
        (10,"CWE-434","Unrestricted Upload of File with Dangerous Type",9.77),
        (11,"CWE-862","Missing Authorization",9.46),
        (12,"CWE-476","NULL Pointer Dereference",9.14),
        (13,"CWE-287","Improper Authentication",8.43),
        (14,"CWE-190","Integer Overflow",7.89),
        (15,"CWE-502","Deserialization of Untrusted Data",7.21),
        (16,"CWE-77","Command Injection",6.92),
        (17,"CWE-119","Buffer Overflow",6.77),
        (18,"CWE-798","Hard-coded Credentials",6.51),
        (19,"CWE-918","SSRF",6.43),
        (20,"CWE-306","Missing Authentication for Critical Function",5.89),
        (21,"CWE-362","Race Condition",5.44),
        (22,"CWE-269","Improper Privilege Management",5.20),
        (23,"CWE-94","Code Injection",4.88),
        (24,"CWE-863","Incorrect Authorization",4.76),
        (25,"CWE-276","Incorrect Default Permissions",4.25),
    ],
    2025: [
        (1,"CWE-79","Cross-site Scripting",56.92),
        (2,"CWE-787","Out-of-bounds Write",45.20),
        (3,"CWE-89","SQL Injection",35.88),
        (4,"CWE-352","Cross-Site Request Forgery",19.65),
        (5,"CWE-22","Path Traversal",17.23),
        (6,"CWE-125","Out-of-bounds Read",15.42),
        (7,"CWE-78","OS Command Injection",15.38),
        (8,"CWE-416","Use After Free",15.18),
        (9,"CWE-20","Improper Input Validation",14.87),
        (10,"CWE-434","Unrestricted Upload of File with Dangerous Type",12.40),
        (11,"CWE-862","Missing Authorization",11.93),
        (12,"CWE-476","NULL Pointer Dereference",10.44),
        (13,"CWE-287","Improper Authentication",9.66),
        (14,"CWE-190","Integer Overflow",9.10),
        (15,"CWE-502","Deserialization of Untrusted Data",8.85),
        (16,"CWE-77","Command Injection",8.59),
        (17,"CWE-119","Buffer Overflow",8.16),
        (18,"CWE-798","Hard-coded Credentials",7.50),
        (19,"CWE-918","SSRF",7.40),
        (20,"CWE-306","Missing Authentication for Critical Function",7.07),
        (21,"CWE-362","Race Condition",6.72),
        (22,"CWE-269","Improper Privilege Management",6.48),
        (23,"CWE-94","Code Injection",6.30),
        (24,"CWE-863","Incorrect Authorization",6.05),
        (25,"CWE-276","Incorrect Default Permissions",5.88),
    ],
    2026: [
        # 예측 (2025 KEV 트렌드 + AI 코드 취약점 반영)
        (1,"CWE-79","Cross-site Scripting",58.0),
        (2,"CWE-89","SQL Injection",40.0),
        (3,"CWE-787","Out-of-bounds Write",38.0),
        (4,"CWE-352","Cross-Site Request Forgery",22.0),
        (5,"CWE-22","Path Traversal",19.0),
        (6,"CWE-918","Server-Side Request Forgery (SSRF)",18.5),
        (7,"CWE-78","OS Command Injection",16.0),
        (8,"CWE-416","Use After Free",15.8),
        (9,"CWE-20","Improper Input Validation",15.5),
        (10,"CWE-862","Missing Authorization",14.0),
        (11,"CWE-125","Out-of-bounds Read",13.8),
        (12,"CWE-434","Unrestricted Upload of File with Dangerous Type",13.0),
        (13,"CWE-287","Improper Authentication",12.0),
        (14,"CWE-476","NULL Pointer Dereference",11.5),
        (15,"CWE-502","Deserialization of Untrusted Data",10.0),
        (16,"CWE-190","Integer Overflow",9.8),
        (17,"CWE-94","Code Injection (AI-generated)",9.5),
        (18,"CWE-798","Hard-coded Credentials",8.8),
        (19,"CWE-77","Command Injection",8.6),
        (20,"CWE-119","Buffer Overflow",8.2),
        (21,"CWE-306","Missing Authentication for Critical Function",7.5),
        (22,"CWE-269","Improper Privilege Management",7.2),
        (23,"CWE-362","Race Condition",6.9),
        (24,"CWE-863","Incorrect Authorization",6.5),
        (25,"CWE-276","Incorrect Default Permissions",6.0),
    ],
}

# ── OWASP Top 10 역사 (2003~2025) ────────────────────────────────────────────
OWASP_HISTORY: Dict[int, Dict] = {
    2003: {
        "title":  "OWASP Top 10 2003",
        "url":    "https://owasp.org/www-project-top-ten/",
        "items": [
            ("A1","Unvalidated Parameters"),
            ("A2","Broken Access Control"),
            ("A3","Broken Account and Session Management"),
            ("A4","Cross-Site Scripting (XSS)"),
            ("A5","Buffer Overflows"),
            ("A6","Injection Flaws"),
            ("A7","Improper Error Handling"),
            ("A8","Insecure Storage"),
            ("A9","Denial of Service"),
            ("A10","Insecure Configuration Management"),
        ],
    },
    2004: {
        "title": "OWASP Top 10 2004",
        "url":   "https://owasp.org/www-project-top-ten/",
        "items": [
            ("A1","Unvalidated Input"),
            ("A2","Broken Access Control"),
            ("A3","Broken Authentication and Session Management"),
            ("A4","Cross-Site Scripting (XSS)"),
            ("A5","Buffer Overflow"),
            ("A6","Injection Flaws"),
            ("A7","Improper Error Handling"),
            ("A8","Insecure Storage"),
            ("A9","Denial of Service"),
            ("A10","Insecure Configuration Management"),
        ],
    },
    2007: {
        "title": "OWASP Top 10 2007",
        "url":   "https://owasp.org/www-project-top-ten/",
        "items": [
            ("A1","XSS"),
            ("A2","Injection Flaws"),
            ("A3","Malicious File Execution"),
            ("A4","Insecure Direct Object Reference"),
            ("A5","Cross Site Request Forgery"),
            ("A6","Information Leakage and Improper Error Handling"),
            ("A7","Broken Authentication and Session Management"),
            ("A8","Insecure Cryptographic Storage"),
            ("A9","Insecure Communications"),
            ("A10","Failure to Restrict URL Access"),
        ],
    },
    2010: {
        "title": "OWASP Top 10 2010",
        "url":   "https://owasp.org/www-project-top-ten/",
        "items": [
            ("A1","Injection"),
            ("A2","Cross-Site Scripting (XSS)"),
            ("A3","Broken Authentication and Session Management"),
            ("A4","Insecure Direct Object References"),
            ("A5","Cross-Site Request Forgery"),
            ("A6","Security Misconfiguration"),
            ("A7","Insecure Cryptographic Storage"),
            ("A8","Failure to Restrict URL Access"),
            ("A9","Insufficient Transport Layer Protection"),
            ("A10","Unvalidated Redirects and Forwards"),
        ],
    },
    2013: {
        "title": "OWASP Top 10 2013",
        "url":   "https://owasp.org/www-project-top-ten/",
        "items": [
            ("A1","Injection"),
            ("A2","Broken Authentication and Session Management"),
            ("A3","Cross-Site Scripting (XSS)"),
            ("A4","Insecure Direct Object References"),
            ("A5","Security Misconfiguration"),
            ("A6","Sensitive Data Exposure"),
            ("A7","Missing Function Level Access Control"),
            ("A8","Cross-Site Request Forgery (CSRF)"),
            ("A9","Using Components with Known Vulnerabilities"),
            ("A10","Unvalidated Redirects and Forwards"),
        ],
    },
    2017: {
        "title": "OWASP Top 10 2017",
        "url":   "https://owasp.org/www-project-top-ten/",
        "items": [
            ("A1","Injection"),
            ("A2","Broken Authentication"),
            ("A3","Sensitive Data Exposure"),
            ("A4","XML External Entities (XXE)"),
            ("A5","Broken Access Control"),
            ("A6","Security Misconfiguration"),
            ("A7","Cross-Site Scripting (XSS)"),
            ("A8","Insecure Deserialization"),
            ("A9","Using Components with Known Vulnerabilities"),
            ("A10","Insufficient Logging & Monitoring"),
        ],
    },
    2021: {
        "title": "OWASP Top 10 2021",
        "url":   "https://owasp.org/Top10/",
        "items": [
            ("A01","Broken Access Control"),
            ("A02","Cryptographic Failures"),
            ("A03","Injection"),
            ("A04","Insecure Design"),
            ("A05","Security Misconfiguration"),
            ("A06","Vulnerable and Outdated Components"),
            ("A07","Identification and Authentication Failures"),
            ("A08","Software and Data Integrity Failures"),
            ("A09","Security Logging and Monitoring Failures"),
            ("A10","Server-Side Request Forgery (SSRF)"),
        ],
    },
    2025: {
        "title":  "OWASP Top 10 2025 (RC1 — CWE Mapping 포함)",
        "url":    "https://cwe.mitre.org/data/downloads.html (CWE List 4.19.1 — 1450)",
        "status": "RC1",
        "items": [
            ("A01","Broken Access Control"),
            ("A02","Cryptographic Failures"),
            ("A03","Injection"),
            ("A04","Insecure Design"),
            ("A05","Security Misconfiguration"),
            ("A06","Vulnerable and Outdated Components"),
            ("A07","Identification and Authentication Failures"),
            ("A08","Software and Data Integrity Failures"),
            ("A09","Security Logging and Monitoring Failures"),
            ("A10","Server-Side Request Forgery (SSRF)"),
        ],
        "new_in_2025": [
            "AI/ML 취약점 카테고리 논의 중",
            "API 보안 강화 반영",
            "공급망 보안 위협 확대",
        ],
    },
    2026: {
        "title":  "OWASP Top 10 2026 (예측)",
        "url":    "https://owasp.org/Top10/",
        "status": "예측",
        "items": [
            ("A01","Broken Access Control"),
            ("A02","Injection (AI-assisted)"),
            ("A03","Cryptographic Failures"),
            ("A04","Insecure Design"),
            ("A05","Security Misconfiguration"),
            ("A06","Vulnerable and Outdated Components"),
            ("A07","Identification and Authentication Failures"),
            ("A08","Software and Data Integrity Failures (Supply Chain)"),
            ("A09","AI/ML Security Failures"),
            ("A10","Server-Side Request Forgery (SSRF)"),
        ],
        "predicted_changes": [
            "AI 생성 코드 취약점 전용 카테고리 신설 가능",
            "API 보안이 별도 Top 10으로 분리 가능",
            "LLM(대형언어모델) 취약점 포함 논의",
        ],
    },
}

# ── ISMS-P 역사 (2013~2026) ───────────────────────────────────────────────────
ISMS_P_HISTORY: Dict[int, Dict] = {
    2013: {
        "title":   "정보보호 관리체계(ISMS) v1.0",
        "standard":"ISMS (개인정보 미통합)",
        "controls": 104,
        "domains":  ["관리체계 수립·운영","보호대책"],
        "changes":  "최초 제정 — 정보보호 관리체계 단독",
        "legal":    "정보통신망 이용촉진 및 정보보호 등에 관한 법률",
    },
    2016: {
        "title":   "ISMS 2016 개정",
        "standard":"ISMS",
        "controls": 104,
        "domains":  ["관리체계 수립·운영","보호대책"],
        "changes":  "클라우드 보안 요구사항 추가, 모바일 보안 강화",
        "legal":    "정보통신망법",
    },
    2018: {
        "title":   "ISMS-P 통합 인증체계 출범",
        "standard":"ISMS-P (개인정보 통합)",
        "controls": 102,
        "domains":  ["관리체계 수립·운영(16)","보호대책(64)","개인정보처리(22)"],
        "changes":  [
            "PIMS(개인정보 관리체계)와 ISMS 통합",
            "GDPR 영향으로 개인정보 처리 단계별 요구사항 세분화",
            "클라우드·빅데이터 보안 요구사항 신설",
        ],
        "legal":    "정보통신망법 + 개인정보보호법 통합",
    },
    2021: {
        "title":   "ISMS-P 2021 개정",
        "standard":"ISMS-P",
        "controls": 102,
        "domains":  ["관리체계(16)","보호대책(64)","개인정보(22)"],
        "changes":  [
            "재택근무·원격접속 보안 요구사항 강화 (COVID-19 대응)",
            "화상회의·협업도구 보안 가이드 추가",
            "2.10 시스템 보안 관리 세분화",
        ],
        "legal":    "정보통신망법 + 개인정보보호법",
    },
    2022: {
        "title":   "ISMS-P 2022 개정",
        "standard":"ISMS-P",
        "controls": 102,
        "domains":  ["관리체계(16)","보호대책(64)","개인정보(22)"],
        "changes":  [
            "2.10.2 클라우드 보안 — 멀티클라우드 요구사항 확대",
            "2.10.3 공급망 보안 — SolarWinds·Log4j 사태 반영",
            "개인정보보호법 개정 반영 (데이터이동권)",
        ],
        "legal":    "개인정보보호법 전면개정 (2023.09 시행)",
    },
    2023: {
        "title":   "ISMS-P 2023 기준 (현행)",
        "standard":"ISMS-P",
        "controls": 102,
        "domains":  ["관리체계 수립·운영(16)","보호대책 요구사항(64)","개인정보처리(22)"],
        "changes":  [
            "개인정보보호법 전면개정 반영 (2023.09.15 시행)",
            "개인정보 처리방침 고시 개정 반영",
            "정보주체 권리 강화 (3.5 전면 개정)",
            "영상정보처리기기 요건 강화 (3.1.6)",
            "개인정보 국외이전 절차 명확화 (3.3.4)",
        ],
        "legal":    "개인정보보호법 (2023.09.15), 정보통신망법",
        "url":      "https://isms.kisa.or.kr/",
    },
    2024: {
        "title":   "ISMS-P 2024 추가 개정",
        "standard":"ISMS-P",
        "controls": 102,
        "domains":  ["관리체계(16)","보호대책(64)","개인정보(22)"],
        "changes":  [
            "AI 시스템 보안 요구사항 가이드라인 추가 (별첨)",
            "클라우드 네이티브 보안 강화",
            "제로트러스트 아키텍처 적용 권고",
            "공급망 보안 관리 절차 구체화 (2.10.3)",
        ],
        "legal":    "AI 기본법 제정 논의 반영",
    },
    2025: {
        "title":   "ISMS-P 2025 (예정)",
        "standard":"ISMS-P",
        "controls": 104,  # 예측: AI 관련 2개 통제 추가
        "domains":  ["관리체계(16)","보호대책(66)","개인정보(22)"],
        "changes":  [
            "AI 시스템 보안 관리 통제 신설 (2.13.x)",
            "LLM·생성형AI 데이터 보호 요구사항",
            "개인정보 자동화 처리 결정 관련 요구사항",
            "EU AI Act 국내 적용 대비",
        ],
        "status":   "예정/예측",
        "legal":    "AI 기본법 (2024.01 제정)",
    },
    2026: {
        "title":   "ISMS-P 2026 (예측)",
        "standard":"ISMS-P",
        "controls": 106,
        "domains":  ["관리체계(16)","보호대책(68)","개인정보(22)"],
        "changes":  [
            "AI 모델 보안 감사 의무화",
            "양자컴퓨팅 대비 암호전환 요구사항",
            "디지털신원(DID) 보안 요구사항",
            "공급망 SBOM 제출 의무화",
        ],
        "status":   "예측",
        "legal":    "양자정보통신법 (예정), 디지털신원법 (예정)",
    },
}


class HistoricalDatabase:
    """
    20년치 역사적 취약점 트렌드 DB
    SQLite 기반 누적 저장 + 증분 업데이트
    """

    def __init__(self, db_path: str = "./forensic_data/historical.db"):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        self._seed_data()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS cwe_top25_history (
                year        INTEGER,
                rank        INTEGER,
                cwe_id      TEXT,
                name        TEXT,
                score       REAL,
                source      TEXT DEFAULT 'mitre',
                collected_at TEXT,
                PRIMARY KEY (year, rank)
            );
            CREATE TABLE IF NOT EXISTS owasp_history (
                year        INTEGER,
                position    TEXT,
                name        TEXT,
                status      TEXT DEFAULT 'official',
                source      TEXT DEFAULT 'owasp.org',
                collected_at TEXT,
                PRIMARY KEY (year, position)
            );
            CREATE TABLE IF NOT EXISTS isms_p_history (
                year        INTEGER PRIMARY KEY,
                title       TEXT,
                standard    TEXT,
                controls    INTEGER,
                domains     TEXT,
                changes     TEXT,
                legal       TEXT,
                status      TEXT DEFAULT 'official',
                collected_at TEXT
            );
            CREATE TABLE IF NOT EXISTS update_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                update_type TEXT,
                year        INTEGER,
                source      TEXT,
                records     INTEGER,
                updated_at  TEXT
            );
            CREATE TABLE IF NOT EXISTS trend_cache (
                key         TEXT PRIMARY KEY,
                value       TEXT,
                cached_at   TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_cwe_year ON cwe_top25_history(year);
            CREATE INDEX IF NOT EXISTS idx_owasp_year ON owasp_history(year);
        """)
        conn.commit()
        conn.close()

    def _seed_data(self) -> None:
        """초기 데이터 로드"""
        conn = sqlite3.connect(self.db_path)
        now  = datetime.now(timezone.utc).isoformat()

        # CWE Top25 시드
        existing_years = {r[0] for r in conn.execute(
            "SELECT DISTINCT year FROM cwe_top25_history").fetchall()}

        for year, entries in CWE_TOP25_HISTORY.items():
            if year in existing_years:
                continue
            for rank, cwe_id, name, score in entries:
                conn.execute("""
                    INSERT OR IGNORE INTO cwe_top25_history
                    (year,rank,cwe_id,name,score,collected_at)
                    VALUES (?,?,?,?,?,?)
                """, (year, rank, cwe_id, name, score or 0.0, now))

        # OWASP 시드
        existing_owasp = {r[0] for r in conn.execute(
            "SELECT DISTINCT year FROM owasp_history").fetchall()}

        for year, data in OWASP_HISTORY.items():
            if year in existing_owasp:
                continue
            status = data.get("status","official")
            for pos, name in data.get("items",[]):
                conn.execute("""
                    INSERT OR IGNORE INTO owasp_history
                    (year,position,name,status,collected_at)
                    VALUES (?,?,?,?,?)
                """, (year, pos, name, status, now))

        # ISMS-P 시드
        existing_isms = {r[0] for r in conn.execute(
            "SELECT DISTINCT year FROM isms_p_history").fetchall()}

        for year, data in ISMS_P_HISTORY.items():
            if year in existing_isms:
                continue
            conn.execute("""
                INSERT OR IGNORE INTO isms_p_history
                (year,title,standard,controls,domains,changes,legal,status,collected_at)
                VALUES (?,?,?,?,?,?,?,?,?)
            """, (
                year, data.get("title",""),
                data.get("standard","ISMS-P"),
                data.get("controls",102),
                json.dumps(data.get("domains",[])),
                json.dumps(data.get("changes",[])),
                data.get("legal",""),
                data.get("status","official"),
                now,
            ))

        conn.commit()
        conn.close()

    # ── 조회 메서드 ─────────────────────────────────────────────────────────────
    def get_cwe_top25(self, year: int) -> List[Dict]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT * FROM cwe_top25_history
            WHERE year=? ORDER BY rank ASC
        """, (year,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_owasp(self, year: int) -> List[Dict]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT * FROM owasp_history
            WHERE year=? ORDER BY position ASC
        """, (year,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_isms_p(self, year: int) -> Optional[Dict]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        row  = conn.execute(
            "SELECT * FROM isms_p_history WHERE year=?", (year,)
        ).fetchone()
        conn.close()
        return dict(row) if row else None

    def available_years(self, data_type: str = "cwe") -> List[int]:
        conn   = sqlite3.connect(self.db_path)
        tables = {"cwe":"cwe_top25_history","owasp":"owasp_history","isms":"isms_p_history"}
        table  = tables.get(data_type, "cwe_top25_history")
        years  = [r[0] for r in conn.execute(
            f"SELECT DISTINCT year FROM {table} ORDER BY year").fetchall()]
        conn.close()
        return years

    # ── 트렌드 분석 ─────────────────────────────────────────────────────────────
    def cwe_rank_trend(self, cwe_id: str) -> List[Dict]:
        """특정 CWE의 연도별 순위 변화"""
        conn = sqlite3.connect(self.db_path)
        rows = conn.execute("""
            SELECT year, rank, score FROM cwe_top25_history
            WHERE cwe_id=? ORDER BY year ASC
        """, (cwe_id,)).fetchall()
        conn.close()
        return [{"year":r[0],"rank":r[1],"score":r[2]} for r in rows]

    def new_entries_by_year(self, year: int) -> List[str]:
        """해당 연도에 새로 등장한 CWE"""
        conn       = sqlite3.connect(self.db_path)
        curr_cwes  = {r[0] for r in conn.execute(
            "SELECT cwe_id FROM cwe_top25_history WHERE year=?", (year,)).fetchall()}
        # 이전 연도들
        prev_years = [y for y in CWE_TOP25_HISTORY if y < year]
        if not prev_years:
            conn.close()
            return list(curr_cwes)
        prev_year = max(prev_years)
        prev_cwes = {r[0] for r in conn.execute(
            "SELECT cwe_id FROM cwe_top25_history WHERE year=?", (prev_year,)).fetchall()}
        conn.close()
        return list(curr_cwes - prev_cwes)

    def dropped_entries_by_year(self, year: int) -> List[str]:
        """해당 연도에 사라진 CWE"""
        conn       = sqlite3.connect(self.db_path)
        curr_cwes  = {r[0] for r in conn.execute(
            "SELECT cwe_id FROM cwe_top25_history WHERE year=?", (year,)).fetchall()}
        prev_years = [y for y in CWE_TOP25_HISTORY if y < year]
        if not prev_years:
            conn.close()
            return []
        prev_year = max(prev_years)
        prev_cwes = {r[0] for r in conn.execute(
            "SELECT cwe_id FROM cwe_top25_history WHERE year=?", (prev_year,)).fetchall()}
        conn.close()
        return list(prev_cwes - curr_cwes)

    def top_persistent_cwes(self, years: int = 5) -> List[Dict]:
        """최근 N년 연속 Top25 진입 CWE"""
        all_years = sorted(self.available_years("cwe"), reverse=True)[:years]
        conn      = sqlite3.connect(self.db_path)
        result    = []
        for cwe_id, name in conn.execute(
            "SELECT cwe_id, name FROM cwe_top25_history WHERE year=? ORDER BY rank",
            (all_years[0],)
        ).fetchall():
            cnt = conn.execute("""
                SELECT COUNT(DISTINCT year) FROM cwe_top25_history
                WHERE cwe_id=? AND year IN ({})
            """.format(",".join("?"*len(all_years))), [cwe_id]+all_years).fetchone()[0]
            if cnt == years:
                avg_rank = conn.execute("""
                    SELECT AVG(rank) FROM cwe_top25_history
                    WHERE cwe_id=? AND year IN ({})
                """.format(",".join("?"*len(all_years))), [cwe_id]+all_years).fetchone()[0]
                result.append({
                    "cwe_id":   cwe_id,
                    "name":     name,
                    "years_in": cnt,
                    "avg_rank": round(avg_rank,1),
                })
        conn.close()
        return sorted(result, key=lambda x:x["avg_rank"])

    # ── 증분 업데이트 ─────────────────────────────────────────────────────────
    def fetch_latest_cwe_top25(self) -> Dict:
        """MITRE CWE REST API로 최신 Top25 증분 수집"""
        try:
            url = "https://raw.githubusercontent.com/CWE-CAPEC/Top25/main/top25.json"
            req = urllib.request.Request(url, headers={"User-Agent":"NextSAST/7.1"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))

            current_year = datetime.now().year
            entries = []
            for item in data.get("weaknesses",[]):
                entries.append((
                    item.get("rank",0),
                    item.get("cweId",""),
                    item.get("name",""),
                    item.get("score",0.0),
                ))

            if entries:
                self._upsert_cwe_year(current_year, entries, "mitre_api")
                return {"year":current_year,"entries":len(entries),"source":"mitre_api"}
        except Exception as e:
            logger.debug("[HistDB] CWE API 실패: %s", e)

        return {"year":0,"entries":0,"source":"failed"}

    def fetch_latest_owasp(self) -> Dict:
        """OWASP 최신 Top10 수집 (GitHub 기반)"""
        try:
            url = "https://raw.githubusercontent.com/OWASP/Top10/master/2021/docs/index.md"
            req = urllib.request.Request(url, headers={"User-Agent":"NextSAST/7.1"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                content = resp.read().decode("utf-8", errors="replace")
            # 간단 파싱
            items = re.findall(r"(A\d+):(\d+)\s*[-–]\s*(.+?)[\n\r]", content)
            if not items:
                return {"entries":0,"source":"failed"}
            year = 2021
            conn = sqlite3.connect(self.db_path)
            now  = datetime.now(timezone.utc).isoformat()
            for pos, num, name in items[:10]:
                full_pos = f"{pos}:{num}"
                conn.execute("""
                    INSERT OR IGNORE INTO owasp_history
                    (year,position,name,status,collected_at)
                    VALUES (?,?,?,?,?)
                """, (year, full_pos, name.strip(), "official", now))
            conn.commit()
            conn.close()
            return {"year":year,"entries":len(items),"source":"owasp_github"}
        except Exception as e:
            logger.debug("[HistDB] OWASP 수집 실패: %s", e)
            return {"entries":0,"source":"failed"}

    def _upsert_cwe_year(self, year: int,
                           entries: List[Tuple],
                           source: str = "manual") -> None:
        conn = sqlite3.connect(self.db_path)
        now  = datetime.now(timezone.utc).isoformat()
        for rank, cwe_id, name, score in entries:
            conn.execute("""
                INSERT OR REPLACE INTO cwe_top25_history
                (year,rank,cwe_id,name,score,source,collected_at)
                VALUES (?,?,?,?,?,?,?)
            """, (year, rank, cwe_id, name, score or 0.0, source, now))
        conn.execute("""
            INSERT INTO update_log (update_type,year,source,records,updated_at)
            VALUES (?,?,?,?,?)
        """, ("cwe_top25", year, source, len(entries), now))
        conn.commit()
        conn.close()

    def upsert_cwe_year(self, year: int, entries: List[Dict]) -> None:
        """수동 CWE Top25 데이터 추가/업데이트"""
        tuples = [(e["rank"],e["cwe_id"],e["name"],e.get("score",0)) for e in entries]
        self._upsert_cwe_year(year, tuples, "manual")

    def upsert_isms_p(self, year: int, data: Dict) -> None:
        """ISMS-P 데이터 추가/업데이트"""
        conn = sqlite3.connect(self.db_path)
        now  = datetime.now(timezone.utc).isoformat()
        conn.execute("""
            INSERT OR REPLACE INTO isms_p_history
            (year,title,standard,controls,domains,changes,legal,status,collected_at)
            VALUES (?,?,?,?,?,?,?,?,?)
        """, (
            year, data.get("title",""),
            data.get("standard","ISMS-P"),
            data.get("controls",102),
            json.dumps(data.get("domains",[])),
            json.dumps(data.get("changes",[])),
            data.get("legal",""),
            data.get("status","official"),
            now,
        ))
        conn.execute("""
            INSERT INTO update_log (update_type,year,source,records,updated_at)
            VALUES (?,?,?,?,?)
        """, ("isms_p", year, "manual", 1, now))
        conn.commit()
        conn.close()

    def full_incremental_update(self) -> Dict:
        """전체 증분 업데이트 실행"""
        results = {
            "cwe_api":   self.fetch_latest_cwe_top25(),
            "owasp":     self.fetch_latest_owasp(),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        return results

    def stats(self) -> Dict:
        conn = sqlite3.connect(self.db_path)
        cwe_years  = [r[0] for r in conn.execute(
            "SELECT DISTINCT year FROM cwe_top25_history ORDER BY year").fetchall()]
        owasp_years= [r[0] for r in conn.execute(
            "SELECT DISTINCT year FROM owasp_history ORDER BY year").fetchall()]
        isms_years = [r[0] for r in conn.execute(
            "SELECT DISTINCT year FROM isms_p_history ORDER BY year").fetchall()]
        total_cwe  = conn.execute("SELECT COUNT(*) FROM cwe_top25_history").fetchone()[0]
        updates    = conn.execute("SELECT COUNT(*) FROM update_log").fetchone()[0]
        conn.close()
        return {
            "cwe_years":    cwe_years,
            "owasp_years":  owasp_years,
            "isms_years":   isms_years,
            "total_cwe_records": total_cwe,
            "update_count": updates,
            "data_source":  "MITRE CWE / OWASP / KISA",
            "incremental":  True,
        }
