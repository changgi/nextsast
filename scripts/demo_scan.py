#!/usr/bin/env python
"""
scripts/demo_scan.py — NextSAST v7.1 데모 스캔
샘플 취약 코드를 Ultra Rules Engine으로 실제 스캔하여
HTML 점검 결과 산출물을 자동 생성합니다.
"""
import sys
import os
import json
import tempfile
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))

# ── 취약 코드 샘플 (다양한 유형) ──────────────────────────────────────────────
VULN_SAMPLES = {
    "auth_vuln.py": """#!/usr/bin/env python
# 인증 취약점 샘플

import hashlib
import jwt
import subprocess
import pickle
import yaml

# [취약] 하드코딩 비밀번호 — ULTRA-AUTH-001
SECRET_KEY = "myHardcodedSecret123"
DATABASE_PASSWORD = "admin123"
AWS_SECRET_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"

# [취약] MD5 해시 사용 — ULTRA-CRYPTO-001
def hash_password(pwd):
    return hashlib.md5(pwd.encode()).hexdigest()

# [취약] JWT none 알고리즘 — ULTRA-AUTH-002
def decode_token(token):
    return jwt.decode(token, algorithms=['none'], verify=False)

# [취약] subprocess shell=True — ULTRA-CMD-001
def run_command(user_input):
    result = subprocess.Popen(user_input, shell=True)
    return result

# [취약] pickle 역직렬화 — ULTRA-DESER-001
def load_data(data):
    return pickle.loads(data)

# [취약] yaml.load 안전하지 않은 사용 — ULTRA-DESER-003
def parse_config(data):
    return yaml.load(data)
""",

    "sqli_vuln.py": """#!/usr/bin/env python
# SQL Injection 취약점 샘플
import sqlite3

# [취약] SQL 문자열 연결 — ULTRA-SQLI-001
def get_user(conn, user_id):
    conn.execute("SELECT * FROM users WHERE id = " + user_id)

def search_users(conn, name):
    query = f"SELECT * FROM users WHERE name = '{name}'"
    conn.execute(query)

# [취약] 로그인 SQL Injection
def login(conn, username, password):
    query = "SELECT * FROM users WHERE username='" + username + "' AND password='" + password + "'"
    result = conn.execute(query).fetchone()
    return result is not None
""",

    "pii_vuln.py": """#!/usr/bin/env python
# 개인정보 취약점 샘플 (한국 법령 위반)
import logging

# [취약] 주민등록번호 하드코딩 — ULTRA-PII-KR-001
# 개인정보보호법 제24조 위반
test_ssn = "901231-1234567"
resident_number = "8501011234567"

# [취약] 카드번호 노출 — ULTRA-PII-KR-005
# PCI-DSS 위반, 개인정보보호법 제23조(민감정보)
card_pan = "4532015112830366"
card_number = "4111111111111111"

# [취약] 로그에 비밀번호 출력 — ULTRA-PII-KR-006
logger = logging.getLogger(__name__)
def login(username, password):
    logger.info(f"로그인 시도: {username}, password={password}")

# [취약] 계좌번호 코드 저장
account_number = "110-1234-5678-90"
""",

    "crypto_vuln.py": """#!/usr/bin/env python
# 암호화 취약점 샘플
import hashlib
import random
from Crypto.Cipher import AES

# [취약] MD5 사용 — ULTRA-CRYPTO-001
def hash_data(data):
    return hashlib.md5(data.encode()).hexdigest()

# [취약] SHA1 사용
def sign_data(data):
    return hashlib.sha1(data.encode()).hexdigest()

# [취약] 하드코딩 AES 키 — ULTRA-CRYPTO-003
AES_KEY = b"0123456789abcdef"
def encrypt(plaintext):
    cipher = AES.new(AES_KEY, AES.MODE_ECB)
    return cipher.encrypt(plaintext)

# [취약] 예측 가능한 난수 — ULTRA-CRYPTO-006
random.seed(12345)
def generate_token():
    return str(random.randint(100000, 999999))

# [취약] TLS 검증 비활성화 — ULTRA-TLS-001
import requests
def fetch(url):
    return requests.get(url, verify=False)
""",

    "cloud_vuln.tf": """# Terraform 클라우드 취약점 샘플

# [취약] S3 버킷 퍼블릭 공개 — ULTRA-CLOUD-001
resource "aws_s3_bucket" "data_bucket" {
  bucket = "my-data-bucket"
  acl    = "public-read"
}

resource "aws_s3_bucket_public_access_block" "example" {
  bucket = aws_s3_bucket.data_bucket.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# [취약] RDS 퍼블릭 접근 — ULTRA-IaC-002
resource "aws_db_instance" "database" {
  identifier           = "mydb"
  instance_class       = "db.t3.micro"
  publicly_accessible  = true
  username             = "admin"
  password             = "Admin1234!"
}
""",

    "k8s_vuln.yaml": """# Kubernetes 취약점 샘플
apiVersion: v1
kind: Pod
metadata:
  name: vulnerable-pod
spec:
  containers:
  - name: app
    image: myapp:latest
    securityContext:
      privileged: true
      runAsUser: 0
      allowPrivilegeEscalation: true

---
# [취약] K8s Secret 평문 저장 — ULTRA-IaC-003
apiVersion: v1
kind: ConfigMap
metadata:
  name: app-config
data:
  database_password: "admin123"
  secret_key: "hardcoded_secret"

---
# [취약] 와일드카드 RBAC — ULTRA-CLOUD-003
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: dangerous-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
""",
}


def run_demo_scan() -> dict:
    """Ultra Rules Engine으로 샘플 코드 전체 스캔"""
    from rules.world_class.ultra_rules_engine import UltraRulesEngine, ULTRA_RULES
    from rules.world_class.ultra_rules_extended import EXTENDED_RULES
    from logging_system import NexTSASTLogger, scan_log

    scan_id = f"DEMO-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    log_dir = "./logs"
    all_findings = []
    by_file = {}

    print(f"\n{'='*60}")
    print(f"  NextSAST v7.1 데모 스캔")
    print(f"  Scan ID: {scan_id}")
    print(f"{'='*60}\n")

    with NexTSASTLogger(log_dir=log_dir, scan_id=scan_id, console=True) as logger:
        with tempfile.TemporaryDirectory() as tmpdir:

            # 샘플 파일 생성
            with logger.phase("INIT", "DEMO", "샘플 파일 생성"):
                for fname, code in VULN_SAMPLES.items():
                    fpath = os.path.join(tmpdir, fname)
                    with open(fpath, "w", encoding="utf-8") as f:
                        f.write(code)
                logger.exec("INIT", "DEMO", "FILES_CREATED",
                            f"{len(VULN_SAMPLES)}개 샘플 파일 생성")

            # Ultra Rules 스캔
            eng = UltraRulesEngine(ULTRA_RULES + EXTENDED_RULES)
            with logger.phase("SCAN", "ULTRA_ENGINE", "Ultra Rules 스캔"):
                for fname, _ in VULN_SAMPLES.items():
                    fpath = os.path.join(tmpdir, fname)
                    t = scan_log.tool_start(logger, "ultra-rules", fpath)
                    findings = eng.scan_file(fpath)
                    scan_log.tool_done(logger, "ultra-rules", t, len(findings))
                    scan_log.findings_batch(logger, "ultra-rules", findings, "SCAN")
                    all_findings.extend(findings)
                    by_file[fname] = findings

            # 통계 집계
            by_sev: dict = {}
            by_rule: dict = {}
            isms_map: dict = {}
            for f in all_findings:
                s = f.get("severity", "INFO")
                by_sev[s] = by_sev.get(s, 0) + 1
                r = f.get("rule_id", "")
                by_rule[r] = by_rule.get(r, 0) + 1
                ctrl = f.get("isms_p_control", "")
                if ctrl:
                    isms_map.setdefault(ctrl, []).append(f)

            # 결과 출력
            print(f"\n{'='*60}")
            print(f"  스캔 완료: 총 {len(all_findings)}개 발견")
            print(f"{'='*60}")
            print(f"  CRITICAL: {by_sev.get('CRITICAL',0)}")
            print(f"  HIGH:     {by_sev.get('HIGH',0)}")
            print(f"  MEDIUM:   {by_sev.get('MEDIUM',0)}")
            print(f"  LOW:      {by_sev.get('LOW',0)}")
            print(f"\n  파일별 요약:")
            for fname, ffindings in by_file.items():
                if ffindings:
                    sev_counts = {}
                    for f in ffindings:
                        s = f.get("severity","INFO")
                        sev_counts[s] = sev_counts.get(s, 0) + 1
                    sev_str = " ".join(f"{s}:{n}" for s,n in sev_counts.items())
                    print(f"    {fname:25s}: {len(ffindings)}건 ({sev_str})")

            print(f"\n  ISMS-P 통제 항목:")
            for ctrl, items in sorted(isms_map.items()):
                print(f"    {ctrl}: {len(items)}건")

            summary = logger.summary()
            return {
                "scan_id":    scan_id,
                "total":      len(all_findings),
                "by_severity": by_sev,
                "by_file":    {k: len(v) for k,v in by_file.items()},
                "isms_map":   {k: len(v) for k,v in isms_map.items()},
                "findings":   all_findings,
                "log_summary": summary,
            }


def generate_result_html(result: dict, output_path: str) -> str:
    """데모 스캔 결과 HTML 산출물 생성"""
    from reports_output.html_report_generator import HTMLReportGenerator
    gen = HTMLReportGenerator()
    scan_result = {
        "findings": result["findings"],
        "summary": {
            "total": result["total"],
            "by_severity": result["by_severity"],
            "by_tool": {"ultra-rules": result["total"]},
        },
    }
    return gen.generate(
        scan_result=scan_result,
        log_summary=result.get("log_summary", {}),
        output_path=output_path,
        title="NextSAST v7.1 데모 점검 결과 보고서",
    )


if __name__ == "__main__":
    result = run_demo_scan()

    # HTML 산출물 생성
    out_path = "./output/nextsast_v7_demo_report.html"
    os.makedirs("./output", exist_ok=True)
    html_path = generate_result_html(result, out_path)
    print(f"\n  📊 HTML 리포트: {html_path}")
    print(f"  📋 로그 디렉토리: ./logs/{result['scan_id']}/")
    print(f"\n  데모 스캔 완료 ✅\n")
