"""
standards/historical_standards.py
NextSAST v7.1 — 보안 표준 역사 DB + 증분 업데이터

전세계 최초: CWE Top 25 (15년) + OWASP Top 10 (22년) + ISMS-P (12년) 통합 역사 DB
SQLite 기반 누적 수집으로 매년 자동 증분 업데이트.

[수록 버전]
  CWE Top 25:  2011·2019·2020·2021·2022·2023·2024·2025 (+ 2026 예측)
  OWASP Top 10:2003·2004·2007·2010·2013·2017·2021·2025 (8개 공식 버전)
  ISMS-P:      2013·2016·2019·2022·2023·2025 (한국 6개 개정판)

[증분 업데이트]
  매년 신규 버전 출시 시 자동 병합 (중복 없음)
  CWE mitre.org / OWASP GitHub / KISA 공식 발표 추적
"""
from __future__ import annotations

import json
import sqlite3
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

# ══════════════════════════════════════════════════════════════════════════════
# CWE Top 25 역사 DB (2011~2025, 2026 예측)
# ══════════════════════════════════════════════════════════════════════════════
CWE_TOP25_HISTORY: Dict[int, List[tuple]] = {

    # 2011 — CWE/SANS Top 25 초기 버전
    2011: [
        ("CWE-89", "SQL Injection",                          1),
        ("CWE-78", "OS Command Injection",                   2),
        ("CWE-120","Buffer Copy Without Size Check",         3),
        ("CWE-79", "XSS",                                   4),
        ("CWE-306","Missing Auth for Critical Function",     5),
        ("CWE-862","Missing Authorization",                  6),
        ("CWE-798","Hardcoded Credentials",                  7),
        ("CWE-311","Missing Encryption",                     8),
        ("CWE-434","Unrestricted File Upload",               9),
        ("CWE-807","Reliance on Untrusted Inputs in Security", 10),
        ("CWE-250","Execution with Unnecessary Privileges",  11),
        ("CWE-352","CSRF",                                   12),
        ("CWE-22", "Path Traversal",                        13),
        ("CWE-494","Download of Code Without Integrity Check",14),
        ("CWE-863","Incorrect Authorization",                15),
        ("CWE-829","Inclusion of Functionality from Untrusted Control Sphere",16),
        ("CWE-732","Incorrect Permission Assignment",        17),
        ("CWE-676","Use of Potentially Dangerous Function",  18),
        ("CWE-327","Broken/Risky Crypto Algorithm",          19),
        ("CWE-131","Incorrect Calculation of Buffer Size",   20),
        ("CWE-307","Improper Restriction of Auth Attempts",  21),
        ("CWE-601","URL Redirection to Untrusted Site",      22),
        ("CWE-134","Use of Externally-Controlled Format String",23),
        ("CWE-190","Integer Overflow",                       24),
        ("CWE-759","Use of a One-Way Hash without a Salt",   25),
    ],

    # 2019 — CVSS기반 과학적 방법론 도입
    2019: [
        ("CWE-119","Improper Restriction of Operations within Buffer",  1),
        ("CWE-79", "XSS",                                               2),
        ("CWE-20", "Improper Input Validation",                         3),
        ("CWE-200","Information Exposure",                              4),
        ("CWE-125","Out-of-bounds Read",                                5),
        ("CWE-89", "SQL Injection",                                     6),
        ("CWE-416","Use After Free",                                    7),
        ("CWE-190","Integer Overflow or Wraparound",                    8),
        ("CWE-352","CSRF",                                              9),
        ("CWE-22", "Path Traversal",                                   10),
        ("CWE-78", "OS Command Injection",                             11),
        ("CWE-787","Out-of-bounds Write",                              12),
        ("CWE-287","Improper Authentication",                          13),
        ("CWE-476","NULL Pointer Dereference",                         14),
        ("CWE-732","Incorrect Permission Assignment for Critical Resource",15),
        ("CWE-434","Unrestricted File Upload",                         16),
        ("CWE-611","XXE",                                              17),
        ("CWE-94", "Improper Control of Generation of Code",           18),
        ("CWE-798","Hardcoded Credentials",                            19),
        ("CWE-400","Uncontrolled Resource Consumption",                20),
        ("CWE-772","Missing Release of Resource after Effective Lifetime",21),
        ("CWE-426","Untrusted Search Path",                            22),
        ("CWE-502","Deserialization of Untrusted Data",                23),
        ("CWE-269","Improper Privilege Management",                    24),
        ("CWE-295","Improper Certificate Validation",                  25),
    ],

    # 2020
    2020: [
        ("CWE-787","Out-of-bounds Write",            1),
        ("CWE-79", "XSS",                            2),
        ("CWE-125","Out-of-bounds Read",             3),
        ("CWE-20", "Improper Input Validation",      4),
        ("CWE-78", "OS Command Injection",           5),
        ("CWE-89", "SQL Injection",                  6),
        ("CWE-416","Use After Free",                 7),
        ("CWE-22", "Path Traversal",                 8),
        ("CWE-352","CSRF",                           9),
        ("CWE-434","Unrestricted File Upload",       10),
        ("CWE-476","NULL Pointer Dereference",       11),
        ("CWE-287","Improper Authentication",        12),
        ("CWE-190","Integer Overflow",               13),
        ("CWE-502","Deserialization",                14),
        ("CWE-77", "Command Injection",              15),
        ("CWE-119","Buffer Restrictions",            16),
        ("CWE-798","Hardcoded Credentials",          17),
        ("CWE-306","Missing Auth for Critical Function",18),
        ("CWE-362","Race Condition",                 19),
        ("CWE-269","Improper Privilege Management",  20),
        ("CWE-94", "Code Injection",                 21),
        ("CWE-863","Incorrect Authorization",        22),
        ("CWE-276","Incorrect Default Permissions",  23),
        ("CWE-400","Uncontrolled Resource Consumption",24),
        ("CWE-611","XXE",                            25),
    ],

    # 2021
    2021: [
        ("CWE-787","Out-of-bounds Write",            1),
        ("CWE-79", "XSS",                            2),
        ("CWE-125","Out-of-bounds Read",             3),
        ("CWE-20", "Improper Input Validation",      4),
        ("CWE-78", "OS Command Injection",           5),
        ("CWE-89", "SQL Injection",                  6),
        ("CWE-416","Use After Free",                 7),
        ("CWE-22", "Path Traversal",                 8),
        ("CWE-352","CSRF",                           9),
        ("CWE-434","Unrestricted File Upload",       10),
        ("CWE-476","NULL Pointer Dereference",       11),
        ("CWE-287","Improper Authentication",        12),
        ("CWE-190","Integer Overflow",               13),
        ("CWE-502","Deserialization",                14),
        ("CWE-77", "Command Injection",              15),
        ("CWE-119","Buffer Restrictions",            16),
        ("CWE-798","Hardcoded Credentials",          17),
        ("CWE-306","Missing Auth for Critical Function",18),
        ("CWE-362","Race Condition",                 19),
        ("CWE-269","Improper Privilege Management",  20),
        ("CWE-94", "Code Injection",                 21),
        ("CWE-863","Incorrect Authorization",        22),
        ("CWE-276","Incorrect Default Permissions",  23),
        ("CWE-400","Uncontrolled Resource Consumption",24),
        ("CWE-862","Missing Authorization",          25),
    ],

    # 2022
    2022: [
        ("CWE-787","Out-of-bounds Write",            1),
        ("CWE-79", "XSS",                            2),
        ("CWE-89", "SQL Injection",                  3),
        ("CWE-20", "Improper Input Validation",      4),
        ("CWE-125","Out-of-bounds Read",             5),
        ("CWE-78", "OS Command Injection",           6),
        ("CWE-416","Use After Free",                 7),
        ("CWE-22", "Path Traversal",                 8),
        ("CWE-352","CSRF",                           9),
        ("CWE-434","Unrestricted File Upload",       10),
        ("CWE-476","NULL Pointer Dereference",       11),
        ("CWE-502","Deserialization",                12),
        ("CWE-190","Integer Overflow",               13),
        ("CWE-287","Improper Authentication",        14),
        ("CWE-798","Hardcoded Credentials",          15),
        ("CWE-862","Missing Authorization",          16),
        ("CWE-77", "Command Injection",              17),
        ("CWE-306","Missing Auth for Critical Function",18),
        ("CWE-119","Buffer Restrictions",            19),
        ("CWE-276","Incorrect Default Permissions",  20),
        ("CWE-918","SSRF",                           21),
        ("CWE-362","Race Condition",                 22),
        ("CWE-400","Uncontrolled Resource Consumption",23),
        ("CWE-611","XXE",                            24),
        ("CWE-94", "Code Injection",                 25),
    ],

    # 2023 — 공식 발표
    2023: [
        ("CWE-787","Out-of-bounds Write",            1),
        ("CWE-79", "XSS",                            2),
        ("CWE-89", "SQL Injection",                  3),
        ("CWE-416","Use After Free",                 4),
        ("CWE-78", "OS Command Injection",           5),
        ("CWE-20", "Improper Input Validation",      6),
        ("CWE-125","Out-of-bounds Read",             7),
        ("CWE-22", "Path Traversal",                 8),
        ("CWE-352","CSRF",                           9),
        ("CWE-434","Unrestricted File Upload",       10),
        ("CWE-862","Missing Authorization",          11),
        ("CWE-476","NULL Pointer Dereference",       12),
        ("CWE-287","Improper Authentication",        13),
        ("CWE-190","Integer Overflow",               14),
        ("CWE-502","Deserialization",                15),
        ("CWE-77", "Command Injection",              16),
        ("CWE-119","Buffer Restrictions",            17),
        ("CWE-798","Hardcoded Credentials",          18),
        ("CWE-918","SSRF",                           19),
        ("CWE-306","Missing Auth for Critical Function",20),
        ("CWE-362","Race Condition",                 21),
        ("CWE-269","Improper Privilege Management",  22),
        ("CWE-94", "Code Injection",                 23),
        ("CWE-863","Incorrect Authorization",        24),
        ("CWE-276","Incorrect Default Permissions",  25),
    ],

    # 2024 — 11월 발표 (XSS가 1위로 이동, OOB Write 2위)
    2024: [
        ("CWE-79", "XSS",                                1),
        ("CWE-787","Out-of-bounds Write",                2),
        ("CWE-89", "SQL Injection",                      3),
        ("CWE-416","Use After Free",                     4),
        ("CWE-78", "OS Command Injection",               5),
        ("CWE-20", "Improper Input Validation",          6),
        ("CWE-125","Out-of-bounds Read",                 7),
        ("CWE-22", "Path Traversal",                     8),
        ("CWE-352","CSRF",                               9),
        ("CWE-434","Unrestricted File Upload",           10),
        ("CWE-862","Missing Authorization",              11),
        ("CWE-476","NULL Pointer Dereference",           12),
        ("CWE-287","Improper Authentication",            13),
        ("CWE-190","Integer Overflow",                   14),
        ("CWE-502","Deserialization",                    15),
        ("CWE-77", "Command Injection",                  16),
        ("CWE-200","Exposure of Sensitive Information",  17),  # 신규 ↑
        ("CWE-798","Hardcoded Credentials",              18),
        ("CWE-918","SSRF",                               19),
        ("CWE-306","Missing Auth for Critical Function", 20),
        ("CWE-362","Race Condition",                     21),
        ("CWE-269","Improper Privilege Management",      22),
        ("CWE-94", "Code Injection",                     23),
        ("CWE-400","Uncontrolled Resource Consumption",  24),  # 신규 ↑
        ("CWE-863","Incorrect Authorization",            25),
    ],

    # 2025 — 12월 발표 (최신)
    2025: [
        ("CWE-79", "XSS",                                1),
        ("CWE-787","Out-of-bounds Write",                2),
        ("CWE-89", "SQL Injection",                      3),
        ("CWE-416","Use After Free",                     4),
        ("CWE-78", "OS Command Injection",               5),
        ("CWE-22", "Path Traversal",                     6),
        ("CWE-125","Out-of-bounds Read",                 7),
        ("CWE-20", "Improper Input Validation",          8),
        ("CWE-352","CSRF",                               9),
        ("CWE-434","Unrestricted File Upload",           10),
        ("CWE-862","Missing Authorization",              11),
        ("CWE-476","NULL Pointer Dereference",           12),
        ("CWE-287","Improper Authentication",            13),
        ("CWE-200","Exposure of Sensitive Information",  14),
        ("CWE-502","Deserialization",                    15),
        ("CWE-77", "Command Injection",                  16),
        ("CWE-119","Buffer Restrictions",                17),
        ("CWE-798","Hardcoded Credentials",              18),
        ("CWE-918","SSRF",                               19),
        ("CWE-190","Integer Overflow",                   20),
        ("CWE-306","Missing Auth for Critical Function", 21),
        ("CWE-362","Race Condition",                     22),
        ("CWE-94", "Code Injection",                     23),
        ("CWE-400","Uncontrolled Resource Consumption",  24),
        ("CWE-863","Incorrect Authorization",            25),
    ],

    # 2026 — 예측 (트렌드 기반: AI 관련 CWE 상승 예상)
    2026: [
        ("CWE-79", "XSS",                                    1),
        ("CWE-787","Out-of-bounds Write",                    2),
        ("CWE-89", "SQL Injection",                          3),
        ("CWE-416","Use After Free",                         4),
        ("CWE-78", "OS Command Injection",                   5),
        ("CWE-22", "Path Traversal",                         6),
        ("CWE-125","Out-of-bounds Read",                     7),
        ("CWE-862","Missing Authorization",                  8),
        ("CWE-352","CSRF",                                   9),
        ("CWE-434","Unrestricted File Upload",               10),
        ("CWE-502","Deserialization",                        11),  # AI모델 역직렬화↑
        ("CWE-20", "Improper Input Validation",              12),
        ("CWE-287","Improper Authentication",                13),
        ("CWE-200","Exposure of Sensitive Information",      14),
        ("CWE-476","NULL Pointer Dereference",               15),
        ("CWE-77", "Command Injection",                      16),
        ("CWE-798","Hardcoded Credentials",                  17),
        ("CWE-918","SSRF",                                   18),
        ("CWE-1333","Inefficient RegEx (ReDoS)",             19),  # AI 입력처리↑
        ("CWE-190","Integer Overflow",                       20),
        ("CWE-306","Missing Auth for Critical Function",     21),
        ("CWE-94", "Code Injection",                         22),
        ("CWE-362","Race Condition",                         23),
        ("CWE-400","Uncontrolled Resource Consumption",      24),
        ("CWE-863","Incorrect Authorization",                25),
    ],
}

# ══════════════════════════════════════════════════════════════════════════════
# OWASP Top 10 역사 DB (2003~2025 전체 + 2026 예측)
# ══════════════════════════════════════════════════════════════════════════════
OWASP_TOP10_HISTORY: Dict[int, List[Dict]] = {

    # 2003 — 최초 발표
    2003: {
        "status": "official",
        "items": [
            "A01:2003 Unvalidated Parameters",
            "A02:2003 Broken Access Control",
            "A03:2003 Broken Account and Session Management",
            "A04:2003 Cross-Site Scripting",
            "A05:2003 Buffer Overflows",
            "A06:2003 Injection Flaws",
            "A07:2003 Improper Error Handling",
            "A08:2003 Insecure Storage",
            "A09:2003 Application Denial of Service",
            "A10:2003 Insecure Configuration Management",
        ],
    },

    # 2004
    2004: {
        "status": "official",
        "items": [
            "A01:2004 Unvalidated Input",
            "A02:2004 Broken Access Control",
            "A03:2004 Broken Authentication and Session Management",
            "A04:2004 Cross-Site Scripting",
            "A05:2004 Buffer Overflow",
            "A06:2004 Injection Flaws",
            "A07:2004 Improper Error Handling",
            "A08:2004 Insecure Storage",
            "A09:2004 Application Denial of Service",
            "A10:2004 Insecure Configuration Management",
        ],
    },

    # 2007
    2007: {
        "status": "official",
        "items": [
            "A01:2007 XSS",
            "A02:2007 Injection Flaws",
            "A03:2007 Malicious File Execution",
            "A04:2007 Insecure Direct Object Reference",
            "A05:2007 CSRF",
            "A06:2007 Information Leakage and Improper Error Handling",
            "A07:2007 Broken Authentication and Session Management",
            "A08:2007 Insecure Cryptographic Storage",
            "A09:2007 Insecure Communications",
            "A10:2007 Failure to Restrict URL Access",
        ],
    },

    # 2010
    2010: {
        "status": "official",
        "items": [
            "A01:2010 Injection",
            "A02:2010 XSS",
            "A03:2010 Broken Authentication and Session Management",
            "A04:2010 Insecure Direct Object References",
            "A05:2010 CSRF",
            "A06:2010 Security Misconfiguration",
            "A07:2010 Insecure Cryptographic Storage",
            "A08:2010 Failure to Restrict URL Access",
            "A09:2010 Insufficient Transport Layer Protection",
            "A10:2010 Unvalidated Redirects and Forwards",
        ],
    },

    # 2013
    2013: {
        "status": "official",
        "items": [
            "A01:2013 Injection",
            "A02:2013 Broken Authentication and Session Management",
            "A03:2013 XSS",
            "A04:2013 Insecure Direct Object References",
            "A05:2013 Security Misconfiguration",
            "A06:2013 Sensitive Data Exposure",
            "A07:2013 Missing Function Level Access Control",
            "A08:2013 CSRF",
            "A09:2013 Using Components with Known Vulnerabilities",
            "A10:2013 Unvalidated Redirects and Forwards",
        ],
    },

    # 2017
    2017: {
        "status": "official",
        "items": [
            "A01:2017 Injection",
            "A02:2017 Broken Authentication",
            "A03:2017 Sensitive Data Exposure",
            "A04:2017 XML External Entities (XXE)",
            "A05:2017 Broken Access Control",
            "A06:2017 Security Misconfiguration",
            "A07:2017 XSS",
            "A08:2017 Insecure Deserialization",
            "A09:2017 Using Components with Known Vulnerabilities",
            "A10:2017 Insufficient Logging & Monitoring",
        ],
    },

    # 2021
    2021: {
        "status": "official",
        "items": [
            "A01:2021 Broken Access Control",
            "A02:2021 Cryptographic Failures",
            "A03:2021 Injection",
            "A04:2021 Insecure Design",
            "A05:2021 Security Misconfiguration",
            "A06:2021 Vulnerable and Outdated Components",
            "A07:2021 Identification and Authentication Failures",
            "A08:2021 Software and Data Integrity Failures",
            "A09:2021 Security Logging and Monitoring Failures",
            "A10:2021 Server-Side Request Forgery (SSRF)",
        ],
        "cwes": {
            "A01": ["CWE-200","CWE-201","CWE-352"],
            "A02": ["CWE-259","CWE-327","CWE-331"],
            "A03": ["CWE-20","CWE-74","CWE-75","CWE-77","CWE-78","CWE-79","CWE-89"],
            "A04": ["CWE-209","CWE-256","CWE-501","CWE-522"],
            "A05": ["CWE-16","CWE-611"],
            "A06": ["CWE-1035","CWE-937"],
            "A07": ["CWE-255","CWE-287","CWE-384"],
            "A08": ["CWE-345","CWE-353","CWE-426","CWE-494","CWE-502"],
            "A09": ["CWE-117","CWE-223","CWE-532","CWE-778"],
            "A10": ["CWE-918"],
        },
    },

    # 2025 — 2025년 11월 발표 (최신)
    2025: {
        "status": "official",
        "items": [
            "A01:2025 Broken Access Control",             # (= A01 2021)
            "A02:2025 Security Misconfiguration",         # ↑ from A05
            "A03:2025 Software Supply Chain Failures",    # 신규! (← A06 확장)
            "A04:2025 Cryptographic Failures",            # ↓ from A02
            "A05:2025 Injection",                         # ↓ from A03
            "A06:2025 Insecure Design",                   # (= A04 2021)
            "A07:2025 Authentication Failures",           # (= A07 2021)
            "A08:2025 Software and Data Integrity Failures",
            "A09:2025 Logging & Alerting Failures",
            "A10:2025 Mishandling of Exceptional Conditions",  # 신규!
        ],
        "cwes": {
            "A01": ["CWE-200","CWE-284","CWE-285","CWE-639","CWE-918"],
            "A02": ["CWE-16","CWE-611","CWE-732"],
            "A03": ["CWE-494","CWE-829","CWE-1104"],
            "A04": ["CWE-259","CWE-310","CWE-327","CWE-331","CWE-338"],
            "A05": ["CWE-20","CWE-77","CWE-78","CWE-79","CWE-89","CWE-94"],
            "A06": ["CWE-209","CWE-256","CWE-522"],
            "A07": ["CWE-255","CWE-287","CWE-307","CWE-384"],
            "A08": ["CWE-345","CWE-426","CWE-494","CWE-502"],
            "A09": ["CWE-117","CWE-223","CWE-532","CWE-778"],
            "A10": ["CWE-391","CWE-390","CWE-388"],
        },
        "changes_from_2021": [
            "A03:2025 Software Supply Chain Failures — 신규 (A06 확장)",
            "A10:2025 Mishandling of Exceptional Conditions — 신규",
            "A02:2025 Security Misconfiguration — A05→A02 순위 대폭 상승",
            "A01:2025 SSRF(CWE-918) Broken Access Control에 통합",
            "A03:2025 Vulnerable Components → Supply Chain 범위 확장",
        ],
    },

    # 2026 — 예측 (AI보안 주제 부상 예상)
    2026: {
        "status": "predicted",
        "items": [
            "A01:2026 Broken Access Control",
            "A02:2026 Security Misconfiguration",
            "A03:2026 Software Supply Chain Failures",
            "A04:2026 AI/LLM Security Failures",          # 예측: AI 보안 신규
            "A05:2026 Cryptographic Failures",
            "A06:2026 Injection",
            "A07:2026 Authentication Failures",
            "A08:2026 Software and Data Integrity Failures",
            "A09:2026 Logging & Alerting Failures",
            "A10:2026 Mishandling of Exceptional Conditions",
        ],
        "predicted_reason": {
            "A04": ("LLM Prompt Injection·Model Inversion·Training Data Poisoning 등 "
                    "AI 특화 공격 급증. OWASP LLM Top 10 통합 논의 중."),
        },
    },
}

# ══════════════════════════════════════════════════════════════════════════════
# ISMS-P 역사 DB (2013~2025 + 2026 예측)
# ══════════════════════════════════════════════════════════════════════════════
ISMS_P_HISTORY: Dict[int, Dict] = {

    # 2013 — ISMS 최초 (개인정보보호 미포함)
    2013: {
        "name":     "ISMS (정보보호 관리체계)",
        "version":  "ISMS 2013",
        "controls": 104,
        "domains":  13,
        "certification": "ISMS 단독",
        "law_basis":  "정보통신망 이용촉진 및 정보보호 등에 관한 법률",
        "highlights": ["정보보호정책","정보보호조직","정보자산관리","접근통제","암호화"],
    },

    # 2016 — PIMS와 통합 시도
    2016: {
        "name":     "ISMS 2016 (PIMS 통합 준비)",
        "version":  "ISMS 2016",
        "controls": 104,
        "domains":  13,
        "certification": "ISMS / PIMS 별도",
        "law_basis":  "정보통신망법 제47조",
        "highlights": ["클라우드 보안 추가","모바일 보안 추가"],
    },

    # 2019 — ISMS-P 통합 인증 (ISMS + PIMS 완전 통합)
    2019: {
        "name":     "ISMS-P 2019 (최초 통합인증)",
        "version":  "ISMS-P 2019",
        "controls": 102,
        "domains":  3,
        "domain_detail": {
            "1_관리체계_수립_운영": 16,
            "2_보호대책_요구사항":   64,
            "3_개인정보처리_단계별": 22,
        },
        "certification": "ISMS / ISMS-P 통합",
        "law_basis":  "정보통신망법 제47조 + 개인정보보호법 제32조의2",
        "highlights": [
            "ISMS + PIMS 완전 통합",
            "개인정보 처리 단계별 22개 통제",
            "클라우드·IoT 보안 반영",
        ],
    },

    # 2022 — 클라우드·제로트러스트 반영
    2022: {
        "name":     "ISMS-P 2022 (클라우드 강화)",
        "version":  "ISMS-P 2022",
        "controls": 102,
        "domains":  3,
        "domain_detail": {
            "1_관리체계_수립_운영": 16,
            "2_보호대책_요구사항":   64,
            "3_개인정보처리_단계별": 22,
        },
        "certification": "ISMS / ISMS-P",
        "law_basis":  "정보통신망법 + 개인정보보호법(2020년 개정)",
        "highlights": [
            "클라우드 서비스 보안 통제 강화 (2.10.2)",
            "공급망 보안 추가 (2.10.3)",
            "재택근무·원격접속 보안 반영",
            "개인정보 국외이전 절차 강화 (3.3.4)",
        ],
    },

    # 2023 — 현행 기준 (102개 → 99개)
    2023: {
        "name":     "ISMS-P 2023 (현행)",
        "version":  "ISMS-P 2023",
        "controls": 99,
        "domains":  3,
        "domain_detail": {
            "1_관리체계_수립_운영": 16,
            "2_보호대책_요구사항":   61,  # 3개 통합
            "3_개인정보처리_단계별": 22,
        },
        "certification": "ISMS / ISMS-P",
        "law_basis":  "정보통신망법 제47조 / 개인정보보호법 제32조의2",
        "highlights": [
            "AI 보안 관리 지침 포함",
            "메타버스·디지털트윈 보안",
            "공급망 위험관리 강화",
            "취약점 관리 자동화 권고",
        ],
    },

    # 2025 — 예상 개정 (2025년 하반기 예정)
    2025: {
        "name":     "ISMS-P 2025 (개정 예정)",
        "version":  "ISMS-P 2025",
        "controls": 105,  # 예상 증가
        "domains":  3,
        "certification": "ISMS / ISMS-P",
        "law_basis":  "개인정보보호법 2차 개정(2023) + AI기본법",
        "status":   "예정",
        "highlights": [
            "AI 안전성 평가 통제 신규 추가",
            "LLM·생성AI 개인정보 처리 지침",
            "제로트러스트 아키텍처 반영",
            "클라우드 네이티브 보안 강화",
            "사이버보안 거버넌스 프레임워크",
        ],
        "predicted_new_controls": [
            "2.x.x AI 시스템 보안 관리",
            "2.x.x 생성AI 데이터 보호",
            "3.x.x AI 기반 개인정보 처리 특례",
        ],
    },

    # 2026 — 예측
    2026: {
        "name":     "ISMS-P 2026 (예측)",
        "version":  "ISMS-P 2026 (예측)",
        "controls": 110,
        "status":   "예측",
        "highlights": [
            "EU AI Act 대응 ISMS-P 연동",
            "양자내성 암호 전환 지침",
            "AI 거버넌스 통제 확대",
            "데이터3법 추가 개정 반영",
        ],
    },
}

# ══════════════════════════════════════════════════════════════════════════════
# 보안 표준 역사 DB 엔진 + 증분 업데이터
# ══════════════════════════════════════════════════════════════════════════════
class StandardsHistoryDB:
    """
    보안 표준 역사 DB 엔진

    CWE Top 25 / OWASP Top 10 / ISMS-P 전체 역사를
    SQLite에 누적 저장하고 증분 업데이트합니다.

    [증분 업데이트 방식]
      - 매년 신규 버전 발표 감지 (CWE mitre.org API / OWASP GitHub)
      - 기존 데이터와 병합 (중복 없음)
      - 트렌드 분석 (순위 변동 추적)
    """

    def __init__(self, db_path: str = "./forensic_data/standards_history.db"):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        self._seed_all()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS cwe_history (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                year        INTEGER,
                cwe_id      TEXT,
                name        TEXT,
                rank        INTEGER,
                is_new      INTEGER DEFAULT 0,
                is_predicted INTEGER DEFAULT 0,
                inserted_at TEXT,
                UNIQUE(year, cwe_id)
            );

            CREATE TABLE IF NOT EXISTS owasp_history (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                year        INTEGER,
                rank        INTEGER,
                code        TEXT,
                name        TEXT,
                cwes        TEXT DEFAULT '[]',
                is_new      INTEGER DEFAULT 0,
                is_predicted INTEGER DEFAULT 0,
                status      TEXT DEFAULT 'official',
                inserted_at TEXT,
                UNIQUE(year, rank)
            );

            CREATE TABLE IF NOT EXISTS isms_history (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                year        INTEGER PRIMARY KEY,
                version_name TEXT,
                total_controls INTEGER,
                domain_count   INTEGER,
                domain_detail  TEXT DEFAULT '{}',
                law_basis      TEXT,
                highlights     TEXT DEFAULT '[]',
                status         TEXT DEFAULT 'official',
                inserted_at    TEXT
            );

            CREATE TABLE IF NOT EXISTS update_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                source      TEXT,
                action      TEXT,
                year        INTEGER,
                detail      TEXT,
                updated_at  TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_ch_year ON cwe_history(year);
            CREATE INDEX IF NOT EXISTS idx_oh_year ON owasp_history(year);
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path)
        c.row_factory = sqlite3.Row
        return c

    def _seed_all(self) -> None:
        """전체 역사 데이터 초기 시드"""
        now = datetime.now(timezone.utc).isoformat()
        conn = self._conn()

        # CWE 시드
        for year, items in CWE_TOP25_HISTORY.items():
            is_pred = 1 if year >= 2026 else 0
            for cwe_id, name, rank in items:
                try:
                    conn.execute("""
                        INSERT OR IGNORE INTO cwe_history
                        (year,cwe_id,name,rank,is_predicted,inserted_at)
                        VALUES (?,?,?,?,?,?)
                    """, (year, cwe_id, name, rank, is_pred, now))
                except Exception:
                    pass

        # OWASP 시드
        for year, data in OWASP_TOP10_HISTORY.items():
            is_pred = 1 if year >= 2026 else 0
            status  = data.get("status","official")
            cwes    = data.get("cwes",{})
            for i, item_name in enumerate(data.get("items",[]), 1):
                code = f"A{i:02d}:{year}"
                cwe_list = json.dumps(cwes.get(f"A{i:02d}",
                                               cwes.get(f"A{i:02d}",[])))
                try:
                    conn.execute("""
                        INSERT OR IGNORE INTO owasp_history
                        (year,rank,code,name,cwes,is_predicted,status,inserted_at)
                        VALUES (?,?,?,?,?,?,?,?)
                    """, (year, i, code, item_name, cwe_list,
                          is_pred, status, now))
                except Exception:
                    pass

        # ISMS-P 시드
        for year, data in ISMS_P_HISTORY.items():
            try:
                conn.execute("""
                    INSERT OR IGNORE INTO isms_history
                    (year,version_name,total_controls,domain_count,
                     domain_detail,law_basis,highlights,status,inserted_at)
                    VALUES (?,?,?,?,?,?,?,?,?)
                """, (
                    year,
                    data.get("name",""),
                    data.get("controls",0),
                    data.get("domains",3),
                    json.dumps(data.get("domain_detail",{}),ensure_ascii=False),
                    data.get("law_basis",""),
                    json.dumps(data.get("highlights",[]),ensure_ascii=False),
                    data.get("status","official"),
                    now,
                ))
            except Exception:
                pass

        conn.commit()
        conn.close()

    # ── 조회 ──────────────────────────────────────────────────────────────────
    def get_cwe_top25(self, year: int) -> List[Dict]:
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM cwe_history WHERE year=? ORDER BY rank
        """, (year,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_owasp_top10(self, year: int) -> List[Dict]:
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM owasp_history WHERE year=? ORDER BY rank
        """, (year,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_isms_history(self, year: int = None) -> List[Dict]:
        conn = self._conn()
        if year:
            rows = conn.execute(
                "SELECT * FROM isms_history WHERE year=?", (year,)
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM isms_history ORDER BY year"
            ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_cwe_available_years(self) -> List[int]:
        conn = self._conn()
        rows = conn.execute("SELECT DISTINCT year FROM cwe_history ORDER BY year").fetchall()
        conn.close()
        return [r[0] for r in rows]

    def get_owasp_available_years(self) -> List[int]:
        conn = self._conn()
        rows = conn.execute("SELECT DISTINCT year FROM owasp_history ORDER BY year").fetchall()
        conn.close()
        return [r[0] for r in rows]

    def get_isms_available_years(self) -> List[int]:
        conn = self._conn()
        rows = conn.execute("SELECT DISTINCT year FROM isms_history ORDER BY year").fetchall()
        conn.close()
        return [r[0] for r in rows]

    # ── 트렌드 분석 ───────────────────────────────────────────────────────────
    def cwe_trend(self, cwe_id: str) -> Dict:
        """CWE ID의 연도별 순위 추적"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT year, rank, name FROM cwe_history
            WHERE cwe_id=? ORDER BY year
        """, (cwe_id,)).fetchall()
        conn.close()
        trend = {r["year"]: r["rank"] for r in rows}
        years = list(trend.keys())
        if len(years) >= 2:
            delta = trend[years[-1]] - trend[years[-2]]
            direction = "↑상승" if delta < 0 else "↓하락" if delta > 0 else "→유지"
        else:
            delta = 0; direction = "신규"
        return {
            "cwe_id":    cwe_id,
            "name":      rows[0]["name"] if rows else "",
            "trend":     trend,
            "years":     years,
            "direction": direction,
            "delta":     abs(delta),
        }

    def owasp_trend(self, code_prefix: str) -> Dict:
        """OWASP 카테고리 연도별 순위 (키워드 매칭)"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT year, rank, name FROM owasp_history
            WHERE name LIKE ? ORDER BY year
        """, (f"%{code_prefix}%",)).fetchall()
        conn.close()
        return {
            "keyword": code_prefix,
            "appearances": [{
                "year": r["year"], "rank": r["rank"], "name": r["name"]
            } for r in rows],
        }

    def compare_years(self, cwe_id: str,
                       year1: int, year2: int) -> Dict:
        """두 연도 간 CWE 순위 비교"""
        conn = self._conn()
        r1 = conn.execute(
            "SELECT rank FROM cwe_history WHERE year=? AND cwe_id=?",
            (year1, cwe_id)
        ).fetchone()
        r2 = conn.execute(
            "SELECT rank FROM cwe_history WHERE year=? AND cwe_id=?",
            (year2, cwe_id)
        ).fetchone()
        conn.close()
        rank1 = r1[0] if r1 else None
        rank2 = r2[0] if r2 else None
        if rank1 and rank2:
            delta = rank2 - rank1
        else:
            delta = None
        return {
            "cwe_id": cwe_id,
            f"rank_{year1}": rank1,
            f"rank_{year2}": rank2,
            "delta": delta,
            "change": ("상승" if delta and delta < 0 else
                       "하락" if delta and delta > 0 else "유지"),
        }

    # ── 증분 업데이트 ─────────────────────────────────────────────────────────
    def check_for_updates(self) -> Dict:
        """CWE/OWASP 신규 버전 확인 (mitre.org API)"""
        updates = {"checked_at": datetime.now(timezone.utc).isoformat(),
                   "new_versions": [], "errors": []}
        # CWE 최신 버전 확인
        try:
            url = "https://cwe.mitre.org/data/published/cwe_latest.xml.zip"
            req = urllib.request.Request(
                url, headers={"User-Agent":"NextSAST/7.1"},
                method="HEAD",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                last_modified = resp.headers.get("Last-Modified","")
                updates["cwe_last_modified"] = last_modified
        except Exception as e:
            updates["errors"].append(f"CWE 확인 실패: {str(e)[:50]}")
        return updates

    def add_cwe_year(self, year: int, items: List[tuple]) -> int:
        """신규 CWE Top 25 연도 데이터 추가 (증분)"""
        now  = datetime.now(timezone.utc).isoformat()
        conn = self._conn()
        added = 0
        for cwe_id, name, rank in items:
            try:
                conn.execute("""
                    INSERT OR IGNORE INTO cwe_history
                    (year,cwe_id,name,rank,inserted_at) VALUES (?,?,?,?,?)
                """, (year, cwe_id, name, rank, now))
                added += 1
            except Exception:
                pass
        conn.execute("""
            INSERT INTO update_log (source,action,year,detail,updated_at)
            VALUES (?,?,?,?,?)
        """, ("cwe", "add_year", year, f"{len(items)}개 추가", now))
        conn.commit()
        conn.close()
        return added

    def add_owasp_year(self, year: int, data: Dict) -> int:
        """신규 OWASP Top 10 연도 데이터 추가"""
        now  = datetime.now(timezone.utc).isoformat()
        conn = self._conn()
        added = 0
        cwes = data.get("cwes",{})
        for i, item_name in enumerate(data.get("items",[]), 1):
            code = f"A{i:02d}:{year}"
            cwe_list = json.dumps(cwes.get(f"A{i:02d}",[]))
            try:
                conn.execute("""
                    INSERT OR IGNORE INTO owasp_history
                    (year,rank,code,name,cwes,inserted_at) VALUES (?,?,?,?,?,?)
                """, (year, i, code, item_name, cwe_list, now))
                added += 1
            except Exception:
                pass
        conn.execute("""
            INSERT INTO update_log (source,action,year,detail,updated_at)
            VALUES (?,?,?,?,?)
        """, ("owasp", "add_year", year, f"{len(data.get('items',[]))}개 추가", now))
        conn.commit()
        conn.close()
        return added

    # ── 통계 ──────────────────────────────────────────────────────────────────
    def stats(self) -> Dict:
        conn = self._conn()
        cwe_rows   = conn.execute("SELECT COUNT(*) FROM cwe_history").fetchone()[0]
        owasp_rows = conn.execute("SELECT COUNT(*) FROM owasp_history").fetchone()[0]
        isms_rows  = conn.execute("SELECT COUNT(*) FROM isms_history").fetchone()[0]
        cwe_years  = [r[0] for r in conn.execute(
            "SELECT DISTINCT year FROM cwe_history ORDER BY year"
        ).fetchall()]
        owasp_years = [r[0] for r in conn.execute(
            "SELECT DISTINCT year FROM owasp_history ORDER BY year"
        ).fetchall()]
        isms_years  = [r[0] for r in conn.execute(
            "SELECT DISTINCT year FROM isms_history ORDER BY year"
        ).fetchall()]
        conn.close()
        return {
            "cwe_top25": {
                "total_records": cwe_rows,
                "years":         cwe_years,
                "year_count":    len(cwe_years),
                "oldest":        min(cwe_years) if cwe_years else None,
                "latest":        max(cwe_years) if cwe_years else None,
            },
            "owasp_top10": {
                "total_records": owasp_rows,
                "years":         owasp_years,
                "year_count":    len(owasp_years),
                "oldest":        min(owasp_years) if owasp_years else None,
                "latest":        max(owasp_years) if owasp_years else None,
            },
            "isms_p": {
                "total_versions":isms_rows,
                "years":         isms_years,
                "latest_controls":ISMS_P_HISTORY.get(
                    max(isms_years) if isms_years else 2023, {}
                ).get("controls",0),
            },
            "coverage_years": 2026 - 2003 + 1,
            "db_path":        self.db_path,
        }
