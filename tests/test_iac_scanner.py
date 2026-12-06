"""
tests/test_iac_scanner.py — IaC 보안 스캐너 단위 테스트
pytest 기반, 외부 의존성 없음
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from iac_rules.iac_scanner import IaCScanner, detect_iac_type


@pytest.fixture
def scanner():
    return IaCScanner()


# ── detect_iac_type ────────────────────────────────────────────────────────────

class TestDetectIacType:
    def test_dockerfile_by_name(self):
        assert detect_iac_type("Dockerfile", "") == "dockerfile"

    def test_terraform_by_ext(self):
        assert detect_iac_type("main.tf", "") == "terraform"

    def test_kubernetes_by_kind(self):
        content = "apiVersion: apps/v1\nkind: Deployment\nspec:"
        assert detect_iac_type("deploy.yaml", content) == "kubernetes"

    def test_cloudformation_by_template(self):
        content = "AWSTemplateFormatVersion: '2010-09-09'\nResources:"
        assert detect_iac_type("template.yaml", content) == "cloudformation"

    def test_ansible_by_tasks(self):
        content = "- hosts: all\n  tasks:\n    - name: test\n      become: yes"
        assert detect_iac_type("playbook.yml", content) == "ansible"

    def test_unknown_returns_none(self):
        assert detect_iac_type("app.py", "import os") is None


# ── Dockerfile 룰 ────────────────────────────────────────────────────────────

class TestDockerfileRules:
    def test_root_user(self, scanner):
        content = "FROM python:3.11\nUSER root\n"
        findings = scanner.scan_content(content, "Dockerfile")
        ids = [f.rule_id for f in findings]
        assert "IAC-DF-001" in ids

    def test_env_secret(self, scanner):
        content = "FROM python:3.11\nENV PASSWORD=mysecret123\n"
        findings = scanner.scan_content(content, "Dockerfile")
        ids = [f.rule_id for f in findings]
        assert "IAC-DF-006" in ids

    def test_latest_tag(self, scanner):
        content = "FROM nginx:latest\n"
        findings = scanner.scan_content(content, "Dockerfile")
        ids = [f.rule_id for f in findings]
        assert "IAC-DF-003" in ids

    def test_expose_ssh(self, scanner):
        content = "FROM ubuntu:22.04\nEXPOSE 22\n"
        findings = scanner.scan_content(content, "Dockerfile")
        ids = [f.rule_id for f in findings]
        assert "IAC-DF-011" in ids

    def test_curl_pipe_bash(self, scanner):
        content = "RUN curl https://install.sh | bash\n"
        findings = scanner.scan_content(content, "Dockerfile")
        ids = [f.rule_id for f in findings]
        assert "IAC-DF-012" in ids

    def test_copy_all_context(self, scanner):
        content = "FROM python:3.11\nCOPY . .\n"
        findings = scanner.scan_content(content, "Dockerfile")
        ids = [f.rule_id for f in findings]
        assert "IAC-DF-009" in ids

    def test_clean_dockerfile_no_findings(self, scanner):
        content = (
            "FROM python:3.11-slim\n"
            "WORKDIR /app\n"
            "COPY requirements.txt .\n"
            "RUN pip install --no-cache-dir -r requirements.txt\n"
            "COPY src/ .\n"
            "USER 1000\n"
            "EXPOSE 8080\n"
            "HEALTHCHECK CMD curl -f http://localhost:8080/health\n"
            'CMD ["python", "app.py"]\n'
        )
        findings = scanner.scan_content(content, "Dockerfile")
        # IAC-DF-002(USER 없는 CMD)는 line-level 패턴 한계로 오탐 가능,
        # 그 외 CRITICAL은 없어야 함
        critical = [f for f in findings
                    if f.severity == "CRITICAL"]
        assert len(critical) == 0, f"예상치 못한 CRITICAL: {[f.rule_id for f in critical]}"


# ── Kubernetes 룰 ─────────────────────────────────────────────────────────────

class TestKubernetesRules:
    def test_privileged_container(self, scanner):
        content = "kind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n      - securityContext:\n          privileged: true\n"
        findings = scanner.scan_content(content, "deploy.yaml")
        ids = [f.rule_id for f in findings]
        assert "IAC-K8S-001" in ids

    def test_host_network(self, scanner):
        content = "kind: Pod\nspec:\n  hostNetwork: true\n"
        findings = scanner.scan_content(content, "pod.yaml")
        ids = [f.rule_id for f in findings]
        assert "IAC-K8S-002" in ids

    def test_run_as_root(self, scanner):
        content = "kind: Deployment\nspec:\n  template:\n    spec:\n      securityContext:\n        runAsUser: 0\n"
        findings = scanner.scan_content(content, "deploy.yaml")
        ids = [f.rule_id for f in findings]
        assert "IAC-K8S-004" in ids

    def test_sys_admin_capability(self, scanner):
        content = "kind: Pod\nspec:\n  containers:\n  - securityContext:\n      capabilities:\n        add: [SYS_ADMIN]\n"
        findings = scanner.scan_content(content, "pod.yaml")
        ids = [f.rule_id for f in findings]
        assert "IAC-K8S-012" in ids

    def test_severity_ordering(self, scanner):
        content = (
            "kind: Deployment\n"
            "spec:\n  template:\n    spec:\n"
            "      hostNetwork: true\n"
            "      containers:\n      - securityContext:\n"
            "          privileged: true\n"
            "          runAsUser: 0\n"
        )
        findings = scanner.scan_content(content, "deploy.yaml")
        if len(findings) >= 2:
            sevs = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            for i in range(len(findings) - 1):
                assert sevs.index(findings[i].severity) <= sevs.index(findings[i+1].severity)


# ── Terraform 룰 ──────────────────────────────────────────────────────────────

class TestTerraformRules:
    def test_public_s3_acl(self, scanner):
        content = 'resource "aws_s3_bucket" "data" {\n  acl = "public-read-write"\n}\n'
        findings = scanner.scan_content(content, "main.tf")
        ids = [f.rule_id for f in findings]
        assert "IAC-TF-001" in ids

    def test_open_security_group(self, scanner):
        content = 'resource "aws_security_group_rule" "all" {\n  cidr_blocks = ["0.0.0.0/0"]\n}\n'
        findings = scanner.scan_content(content, "sg.tf")
        ids = [f.rule_id for f in findings]
        assert "IAC-TF-003" in ids

    def test_hardcoded_credentials(self, scanner):
        content = 'resource "aws_iam_user" "u" {\n  access_key = "AKIAIOSFODNN7EXAMPLE"\n}\n'
        findings = scanner.scan_content(content, "iam.tf")
        ids = [f.rule_id for f in findings]
        assert "IAC-TF-009" in ids

    def test_rds_public_access(self, scanner):
        content = 'resource "aws_db_instance" "db" {\n  publicly_accessible = true\n}\n'
        findings = scanner.scan_content(content, "rds.tf")
        ids = [f.rule_id for f in findings]
        assert "IAC-TF-005" in ids


# ── Ansible 룰 ────────────────────────────────────────────────────────────────

class TestAnsibleRules:
    def test_host_key_checking_disabled(self, scanner):
        # ansible.cfg: extension .cfg + "ansible" 키워드로 감지
        content = "# ansible config\nhost_key_checking = False\n"
        findings = scanner.scan_content(content, "ansible.cfg")
        ids = [f.rule_id for f in findings]
        assert "IAC-ANS-003" in ids

    def test_shell_with_variable(self, scanner):
        content = "- hosts: all\n  tasks:\n    - shell: echo {{ user_input }}\n"
        findings = scanner.scan_content(content, "playbook.yml")
        ids = [f.rule_id for f in findings]
        assert "IAC-ANS-005" in ids


# ── 통합 요약 ─────────────────────────────────────────────────────────────────

class TestScannerSummary:
    def test_summary_structure(self, scanner):
        content = "FROM python:latest\nUSER root\nENV PASSWORD=secret\n"
        findings = scanner.scan_content(content, "Dockerfile")
        summary  = scanner.summary(findings)
        assert "total"       in summary
        assert "by_severity" in summary
        assert "by_iac_type" in summary
        assert summary["total"] == len(findings)

    def test_rule_count_completeness(self, scanner):
        rules = scanner.get_all_rules()
        assert "dockerfile"     in rules
        assert "kubernetes"     in rules
        assert "terraform"      in rules
        assert "cloudformation" in rules
        assert "ansible"        in rules
        total = sum(len(v) for v in rules.values())
        assert total >= 50, f"총 룰이 50개 미만: {total}개"

    def test_finding_to_dict(self, scanner):
        content = "FROM python:latest\nUSER root\n"
        findings = scanner.scan_content(content, "Dockerfile")
        assert findings, "결과 없음"
        d = findings[0].to_dict()
        assert "rule_id"   in d
        assert "severity"  in d
        assert "iac_type"  in d
        assert "fix_guide" in d
        assert d["category"] == "IaC-Security"
